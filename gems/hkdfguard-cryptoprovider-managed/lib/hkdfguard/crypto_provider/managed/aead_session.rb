# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # An AEAD cipher bound to one key for its whole life, sealing into nonce(12) ‖ ciphertext ‖
      # tag(16) with a random nonce per encryption. Held for a while and closed (dropping every
      # cipher context and wiping the key) when no longer needed. Thread-safe.
      #
      # An OpenSSL cipher context is mutated by every call - the nonce is set, then the data run
      # through it - so two threads sharing one could encrypt under each other's nonce. Each call
      # takes a context for its sole use from a pool (one for encryption, one for decryption), which
      # grows to the peak concurrency and no further.
      class AeadSession
        TAG_SIZE = 16
        NONCE_SIZE = 12
        KEY_LENGTH = 32
        TAG_MISMATCH = "The computed authentication tag did not match the input authentication tag."

        # The default nonce source: the system's cryptographic generator.
        RANDOM_NONCE = ->(size) { Random.urandom(size) }

        Telemetry = Diagnostics::Telemetry
        Names = Diagnostics::ActivityNames::CryptoProviderManaged
        Attributes = Diagnostics::AttributeNames
        private_constant :Telemetry, :Names, :Attributes

        attr_reader :algorithm, :budget

        # A session for algorithm over dek (a SecretBuffer this call takes: an AES-256-GCM session
        # keeps it; a ChaCha20-Poly1305 session derives K_chacha from it and closes it). Raises
        # ArgumentError for an empty, all-zero or wrongly sized DEK, or an unknown algorithm; dek is
        # closed either way, however the call unwinds.
        #
        # Private, as InMemoryCryptoProvider.from_dek is: a caller-chosen DEK or nonce source is never
        # part of the public API. InMemoryCryptoProvider and PipelineDataProtector reach it with send.
        def self.create(algorithm, dek, budget, logger: nil, nonce_source: RANDOM_NONCE)
          session = nil
          algorithm = Abstractions::AeadAlgorithm.coerce(algorithm)
          check_key(dek)
          key = algorithm == Abstractions::AeadAlgorithm::CHACHA20_POLY1305 ? derive_chacha_key(dek) : dek
          session = new(algorithm, key, budget, logger, nonce_source)
        ensure
          dek.close if session.nil? && dek.is_a?(SecretBuffer)
        end
        private_class_method :create

        def self.check_key(dek)
          raise ArgumentError, "The key must be a HkdfGuard::SecretBuffer." unless dek.is_a?(SecretBuffer)
          raise ArgumentError, "The key must not be empty or all zero." if dek.zero?
          raise ArgumentError, "The key must be exactly #{KEY_LENGTH} bytes." unless dek.bytesize == KEY_LENGTH
        end
        private_class_method :check_key

        def self.derive_chacha_key(dek)
          dek.with_bytes do |bytes|
            derived = AeadKeys.derive_chacha20_poly1305_key(bytes)
            SecretBuffer.from(derived)
          end
        ensure
          dek.close
        end
        private_class_method :derive_chacha_key

        def initialize(algorithm, key, budget, logger, nonce_source)
          raise ArgumentError, "budget is required." if budget.nil?

          @algorithm = algorithm
          @key = key
          @budget = budget
          @logger = logger
          @nonce_source = nonce_source
          @cipher_name = algorithm == Abstractions::AeadAlgorithm::AES_256_GCM ? "aes-256-gcm" : "chacha20-poly1305"
          @idle = { encrypt: [], decrypt: [] }
          @instance_count = 0
          @lock = Mutex.new
          @closed = false
          # Built eagerly, so a bad key fails here.
          give_back(:encrypt, build(:encrypt))
        end
        private_class_method :new

        def closed? = @closed

        # Cipher contexts built so far: the peak concurrency seen.
        def instance_count = @lock.synchronize { @instance_count }

        # Contexts pooled and not in use right now.
        def idle_instance_count = @lock.synchronize { @idle.values.sum(&:size) }

        # The sealed message for plaintext (a binary String, left for the caller to wipe) with aad, or
        # nil when the session is closed - then nothing was counted against the key.
        def seal(plaintext, aad)
          cipher = rent(:encrypt)
          return nil if cipher.nil?

          begin
            Telemetry::CRYPTO_PROVIDER_MANAGED.in_span(Names::ENCRYPT) do |span|
              span.set_attribute(Attributes::ALGORITHM, algorithm.name)
              Telemetry::CRYPTO_PROVIDER_MANAGED.log_sensitive_operation(
                span, Names::ENCRYPT,
                Attributes::PLAINTEXT_LENGTH => plaintext.bytesize, Attributes::AAD_LENGTH => aad.bytesize
              )
              warn_of_budget(span) if budget.consume
              core_seal(cipher, plaintext, aad)
            end
          ensure
            give_back(:encrypt, cipher)
          end
        end

        # The plaintext in sealed (nonce ‖ ciphertext ‖ tag) as a new SecretBuffer, or nil when the
        # session is closed. Raises AuthenticationTagMismatchError when it doesn't authenticate.
        def open(sealed, aad)
          cipher = rent(:decrypt)
          return nil if cipher.nil?

          begin
            Telemetry::CRYPTO_PROVIDER_MANAGED.in_span(Names::DECRYPT) do |span|
              span.set_attribute(Attributes::ALGORITHM, algorithm.name)
              Telemetry::CRYPTO_PROVIDER_MANAGED.log_sensitive_operation(
                span, Names::DECRYPT,
                Attributes::CIPHERTEXT_LENGTH => sealed.bytesize, Attributes::AAD_LENGTH => aad.bytesize
              )
              core_open(cipher, sealed, aad)
            end
          ensure
            give_back(:decrypt, cipher)
          end
        end

        # Drops every pooled context, overwriting its key, and wipes the key. A context an in-flight
        # call holds is dropped when that call gives it back. Safe to call more than once.
        def close
          @lock.synchronize do
            return if @closed

            @closed = true
            begin
              drain_idle
            ensure
              @key.close
            end
          end
          nil
        end

        def inspect = "#<#{self.class.name} #{algorithm.name}#{' closed' if closed?}>"

        private

        # The key the ciphers are built from - the DEK, or K_chacha - for tests to see it wiped.
        attr_reader :key

        def warn_of_budget(span)
          count = budget.count
          span.add_event(Diagnostics::EventNames::ENCRYPTION_BUDGET_WARNING,
                         attributes: { Attributes::ENCRYPTION_COUNT => count,
                                       Attributes::ENCRYPTION_LIMIT => budget.limit })
          # A span event alone is lost without a tracer; the log is not.
          Diagnostics::Log.encryption_budget_warning(@logger, count, budget.limit)
        end

        def core_seal(cipher, plaintext, aad)
          nonce = @nonce_source.call(NONCE_SIZE)
          raise CryptographicError, "The nonce source must give #{NONCE_SIZE} bytes." if nonce.bytesize != NONCE_SIZE

          cipher.iv = nonce
          cipher.auth_data = aad
          ciphertext = plaintext.empty? ? "".b : cipher.update(plaintext)
          ciphertext << cipher.final
          nonce.b << ciphertext << cipher.auth_tag(TAG_SIZE)
        end

        def core_open(cipher, sealed, aad)
          raise ArgumentError, "Ciphertext too short." if sealed.bytesize < NONCE_SIZE + TAG_SIZE

          length = sealed.bytesize - NONCE_SIZE - TAG_SIZE
          cipher.iv = sealed.byteslice(0, NONCE_SIZE)
          cipher.auth_tag = sealed.byteslice(NONCE_SIZE + length, TAG_SIZE)
          cipher.auth_data = aad
          plaintext = length.zero? ? "".b : cipher.update(sealed.byteslice(NONCE_SIZE, length))
          plaintext << cipher.final
          SecretBuffer.from(plaintext)
        rescue OpenSSL::Cipher::CipherError
          ArrayUtility.zero_memory(plaintext)
          raise AuthenticationTagMismatchError, TAG_MISMATCH
        end

        # A context for the calling operation's sole use, or nil once the session is closed.
        def rent(mode)
          @lock.synchronize do
            return nil if @closed

            @idle[mode].pop || build(mode)
          end
        end

        # Gives a rented context back - or drops it, once the session is closed.
        def give_back(mode, cipher)
          @lock.synchronize do
            if @closed
              scrub(cipher)
            else
              @idle[mode].push(cipher)
            end
          end
        end

        # Called holding the lock, or from the constructor.
        def build(mode)
          cipher = OpenSSL::Cipher.new(@cipher_name)
          mode == :encrypt ? cipher.encrypt : cipher.decrypt
          @key.with_bytes { |bytes| cipher.key = bytes }
          @instance_count += 1
          cipher
        end

        def drain_idle
          @idle.each_value do |pool|
            scrub(pool.pop) until pool.empty?
          end
        end

        # Overwrites the key schedule a context holds; Ruby can't free it on demand.
        def scrub(cipher)
          cipher.key = "\0" * KEY_LENGTH
        end
      end
    end
  end
end
