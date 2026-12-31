# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # The deployment pipeline's data protector (spec §9.1): generates one random 32-byte DEK in
      # memory and encrypts every value with it under one algorithm - no KEK, no key ring, no refresh.
      # Each value is bound to the identifier it is stored under (ProtectedConfigurationPurpose AAD),
      # formatted by the given format provider and tagged with key_version.
      #
      # The DEK exists in memory only, and is persisted only on the host. No public API accepts one,
      # so every run, and every protector, has its own. It leaves the process only through #write_dek
      # or #key_as_base64, to the hkdfguard CLI that wraps it on the host (hkdfguard wrap --dek-stdin).
      # Never write it to a secret store, a pipeline variable, an artifact, a cache or a log. Both
      # hand over the DEK itself, never ChaCha20-Poly1305's derived key: the host derives that.
      #
      # The host must register the resulting key file at key_version with the same algorithm: neither
      # the key file nor the DEK records it.
      #
      # close wipes the DEK, the derived key and the base64 form; any use afterwards raises
      # ObjectDisposedError.
      class PipelineDataProtector
        include Abstractions::PipelineDataProtector

        KEY_LENGTH = 32
        Telemetry = Diagnostics::Telemetry
        Names = Diagnostics::ActivityNames::DataProtection
        Attributes = Diagnostics::AttributeNames
        private_constant :Telemetry, :Names, :Attributes

        attr_reader :algorithm, :key_version

        # format_provider formats and parses the values (a DefaultFormatProvider, say); key_version is
        # stamped on every value, the version the key will be registered under once wrapped.
        def initialize(format_provider, key_version, algorithm = Abstractions::AeadAlgorithm::AES_256_GCM)
          setup(format_provider, key_version, SecretBuffer.random(KEY_LENGTH), algorithm, EncryptionBudget.new,
                AeadSession::RANDOM_NONCE)
        end

        # Tests and the compatibility corpus only: a protector over a known DEK (a SecretBuffer it
        # takes). Never part of the public API (§9.1).
        def self.with_dek(format_provider, key_version, dek, algorithm = Abstractions::AeadAlgorithm::AES_256_GCM,
                          budget: EncryptionBudget.new, nonce_source: AeadSession::RANDOM_NONCE)
          allocate.tap do |protector|
            protector.send(:setup, format_provider, key_version, dek, algorithm, budget, nonce_source)
          end
        end
        private_class_method :with_dek

        # Encryptions performed under this key so far; encrypt stops at the budget's limit.
        def encryption_count = @budget.count

        # The DEK as base64, in a SecretBuffer this protector owns: encoded once, the same buffer
        # returned on every call, wiped and closed by #close.
        def key_as_base64
          @lock.synchronize do
            ensure_open
            @base64 ||= @dek.with_bytes { |bytes| SecretBuffer.from([bytes].pack("m0")) }
          end
        end

        # Writes the DEK as base64 to io, then flushes it.
        def write_dek(io)
          raise ArgumentError, "io is required." if io.nil?

          ascii = @lock.synchronize do
            ensure_open
            @dek.with_bytes { |bytes| [bytes].pack("m0") } # the DEK, never K_chacha
          end
          io.write(ascii)
          io.flush if io.respond_to?(:flush)
          nil
        ensure
          ArrayUtility.zero_memory(ascii)
        end

        # The stored form of plaintext (wiped), bound to secret_identifier.
        def encrypt(plaintext, secret_identifier)
          Telemetry::DATA_PROTECTION.in_span(Names::PROTECTOR_ENCRYPT) do |span|
            Telemetry::DATA_PROTECTION.log_sensitive_operation(
              span, Names::PROTECTOR_ENCRYPT, Attributes::NAME => secret_identifier.to_s
            ) { { Attributes::PLAINTEXT_LENGTH => Plaintext.bytesize(plaintext) } }
            Plaintext.consume(plaintext) do |bytes|
              session = current_session
              aad = Abstractions::ProtectedConfigurationPurpose.aad_for(secret_identifier)
              value = AeadValueCodec.seal(session, bytes, aad)
              raise ObjectDisposedError, "#{self.class.name} has been closed." if value.nil?

              @format_provider.format(@key_version, value)
            end
          end
        rescue StandardError
          # consume wipes on every path it reaches; this covers a failure before it (the length, the
          # tracer).
          Plaintext.wipe(plaintext)
          raise
        end

        # The text in encrypted, bound to secret_identifier, as a UTF-8 String the caller should wipe.
        # Raises KeyNotFoundError when it was protected under another key version.
        def decrypt(encrypted, secret_identifier)
          Telemetry::DATA_PROTECTION.in_span(Names::PROTECTOR_DECRYPT) do |span|
            Telemetry::DATA_PROTECTION.log_sensitive_operation(
              span, Names::PROTECTOR_DECRYPT,
              Attributes::NAME => secret_identifier.to_s, Attributes::ENCRYPTED_LENGTH => encrypted.to_s.length
            )
            buffer = decrypt_bytes(encrypted, secret_identifier)
            begin
              Plaintext.buffer_to_text(buffer)
            ensure
              buffer.close
            end
          end
        end

        def max_decrypted_length(encrypted) = @format_provider.max_decrypted_length(encrypted)

        # Wipes the session's key, the DEK and its base64 form. Safe to call more than once.
        def close
          @lock.synchronize do
            session = @session
            return nil if session.nil?

            @session = nil
            begin
              session.close
            ensure
              @dek.close
              @base64&.close
            end
          end
          nil
        end

        def closed? = @session.nil?

        def inspect = "#<#{self.class.name} v#{key_version} #{algorithm.name}#{' closed' if closed?}>"

        private

        def setup(format_provider, key_version, dek, algorithm, budget, nonce_source)
          raise ArgumentError, "The key must be a HkdfGuard::SecretBuffer." unless dek.is_a?(SecretBuffer)

          setup_with(format_provider, key_version, dek, algorithm, budget, nonce_source)
        ensure
          # However setup unwinds (Timeout's default exception and Thread#kill aren't StandardErrors),
          # a DEK not taken into a working protector is wiped.
          dek.close if @dek.nil? && dek.is_a?(SecretBuffer)
        end

        def setup_with(format_provider, key_version, dek, algorithm, budget, nonce_source)
          raise ArgumentError, "format_provider is required." if format_provider.nil?

          algorithm = Abstractions::AeadAlgorithm.coerce(algorithm)
          # The session takes a copy - keeping it for AES-256-GCM, deriving K_chacha from it and
          # closing it for ChaCha20-Poly1305 - so the DEK itself is kept for delivery.
          session_key = dek.with_bytes { |bytes| SecretBuffer.from(bytes) }
          @session = AeadSession.send(:create, algorithm, session_key, budget, nonce_source: nonce_source)
          @format_provider = format_provider
          @key_version = key_version
          @dek = dek
          @budget = budget
          @algorithm = algorithm
          @base64 = nil
          @lock = Mutex.new
        end

        def decrypt_bytes(encrypted, secret_identifier)
          session = current_session
          aad = Abstractions::ProtectedConfigurationPurpose.aad_for(secret_identifier)
          parsed = @format_provider.parse(encrypted)
          unless parsed.key_version == @key_version
            raise KeyNotFoundError, "No key is registered for version #{parsed.key_version}."
          end

          plaintext = AeadValueCodec.open(session, parsed.value, aad)
          raise ObjectDisposedError, "#{self.class.name} has been closed." if plaintext.nil?

          plaintext
        end

        def current_session
          session = @session
          raise ObjectDisposedError, "#{self.class.name} has been closed." if session.nil?

          session
        end

        def ensure_open
          raise ObjectDisposedError, "#{self.class.name} has been closed." if @session.nil?
        end
      end
    end
  end
end
