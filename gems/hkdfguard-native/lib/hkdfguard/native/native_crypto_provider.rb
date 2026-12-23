# frozen_string_literal: true

module HkdfGuard
  module Native
    # A key held by the native HkdfGuard library: a key file's DEK, or a native ephemeral key's (a
    # payload the library generated and wrapped, kept here in a SecretBuffer only). The DEK - and, for
    # ChaCha20-Poly1305, K_chacha - never enters Ruby's memory: every call hands the library the
    # plaintext or value, and it encrypts into the value form (AeadValue) or decrypts from it.
    #
    # Made only by NativeCryptoProviderFactory, which opens the key's native session first. Thread-safe.
    # A call that has to reopen the session (after an idle eviction, or a key file change) does so on
    # the calling thread, which on a TPM takes tens to hundreds of milliseconds; the call runs without
    # the interpreter lock. Every other call is in-memory AEAD.
    class NativeCryptoProvider
      include Abstractions::CryptoProvider

      S = Interop::NativeStatus

      # The probe's AAD: matches no purpose a protector or cache produces.
      OPEN_AAD = "HkdfGuard.Native:open"
      RELEASE_OPERATION = "hkdfguard.native.release_wrapped_key"

      # The service whose KEK the key is wrapped under.
      attr_reader :service_name
      # The key file's full path; nil for a native ephemeral key.
      attr_reader :key_file_path
      attr_reader :algorithm

      def self.for_key_file(native, service_name, key_file_path, algorithm, logger)
        new(native, service_name, key_file_path, nil, algorithm, logger)
      end

      # payload: a SecretBuffer holding exactly the payload; ownership transfers.
      def self.for_wrapped_key(native, service_name, payload, algorithm, logger)
        new(native, service_name, nil, payload, algorithm, logger)
      end

      def initialize(native, service_name, key_file_path, payload, algorithm, logger)
        @native = native
        @service_name = service_name
        @key_file_path = key_file_path
        @payload = payload
        @algorithm = algorithm
        @logger = logger
        @identity = NativeKeyIdentity.new(service_name: service_name, key_file_path: key_file_path,
                                          algorithm: algorithm)
        @gate = Mutex.new
        # 1 while the provider is live, plus one per call in flight. close takes the 1 away; whoever
        # brings it to 0 releases a native ephemeral key's session and wipes its payload - so neither
        # happens under a call still using them, and close never waits.
        @references = 1
        @closed = false
        # §12: logged once per change, never per call.
        @logged = {}
      end
      private_class_method :new

      # True for a native ephemeral key, whose payload lives only in this provider.
      def wrapped? = !@payload.nil?

      # Tests only: whether the payload is gone (released and wiped after the last reference went).
      def payload_released? = wrapped? && @payload.closed?

      def closed? = @closed

      def inspect = "#<#{self.class.name} #{@identity}#{' closed' if closed?}>"

      # The value form of plaintext (a String or SecretBuffer, wiped on every path) with aad. Raises
      # ObjectDisposedError once closed, ArgumentError past the native maximum,
      # EncryptionLimitReachedError at the key's budget or the policy's encrypt_max_age_seconds, and
      # the §11 error for any other refusal.
      def encrypt(plaintext, aad = "")
        call(plaintext) do
          size = Plaintext.bytesize(plaintext)
          max = Interop::HkdfGuardNative::AEAD_MAX_PLAINTEXT_LENGTH
          raise ArgumentError, "The plaintext is over the native maximum of #{max} bytes." if size > max

          expected = value_length(size)
          result = seal(aad, plaintext)
          raise failed(result.status, :encrypt) unless result.ok?

          on_success
          check_value_length(result.output, expected, size)
        end
      end

      # The plaintext in value as a new SecretBuffer. Raises ObjectDisposedError once closed,
      # ArgumentError when value can't be a value, AuthenticationTagMismatchError when it doesn't
      # authenticate, and the §11 error for any other refusal.
      def decrypt(value, aad = "")
        call do
          # The format provider has already refused anything that isn't canonical: a backstop.
          unless value.is_a?(String) && (value.bytesize % 4).zero? && value.bytesize >= Abstractions::AeadValue::MIN_LENGTH
            raise ArgumentError, "Value malformed."
          end

          result = unseal(aad, value)
          raise failed(result.status, :decrypt) unless result.ok?

          on_success
          result.output
        end
      end

      # The §6.2 probe: an empty plaintext under OPEN_AAD, its value discarded. Runs every check a
      # first call runs - key file trust, KEK access, policy, memory locking, the algorithm - so a bad
      # key fails here rather than at the first encrypt.
      def open
        result = seal(OPEN_AAD, String.new)
        raise NativeErrors.map(result.status, :open, @identity, @native) unless result.ok?

        nil
      end

      # Marks the provider closed; later calls raise ObjectDisposedError, with the plaintext wiped.
      # Never blocks. A key file's native session is left to the library, which wipes it after its
      # idle timeout, when the file changes, or at process exit. A native ephemeral key's session is
      # released, and its payload wiped, as soon as calls already in flight finish. Safe to call more
      # than once.
      def close
        first = @gate.synchronize { !@closed && (@closed = true) }
        leave if first
        nil
      end

      private

      def seal(aad, plaintext)
        if wrapped?
          @native.encrypt_wrapped(@service_name, @payload, @algorithm, aad, plaintext)
        else
          @native.encrypt(@service_name, @key_file_path, @algorithm, aad, plaintext)
        end
      end

      def unseal(aad, value)
        if wrapped?
          @native.decrypt_wrapped(@service_name, @payload, @algorithm, aad, value)
        else
          @native.decrypt(@service_name, @key_file_path, @algorithm, aad, value)
        end
      end

      # Runs the block holding a reference; plaintext, when given, is wiped however it ends.
      def call(plaintext = nil)
        raise ObjectDisposedError, "#{self.class.name} has been closed." unless enter

        begin
          yield
        ensure
          leave
        end
      ensure
        Plaintext.wipe(plaintext) unless plaintext.nil?
      end

      def check_value_length(value, expected, size)
        return value if value.bytesize == expected

        ArrayUtility.zero_memory(value)
        raise CryptographicError,
              "#{@identity}: the native library reported writing #{value.bytesize} characters, not the " \
              "#{expected} a value of #{size} bytes takes."
      end

      # Refused once closed, even while another call still holds a reference: otherwise steady
      # overlapping calls would keep a closed provider working, and its session open, indefinitely.
      def enter
        @gate.synchronize do
          next false if @closed || !@references.positive?

          @references += 1
          true
        end
      end

      def leave
        release_native_key if @gate.synchronize { (@references -= 1).zero? }
      end

      # The last reference is gone: a native ephemeral key's session is ended now rather than at its
      # idle timeout, and its payload wiped. A key file's session is the library's to end (spec §6.3).
      def release_native_key
        return unless wrapped?

        begin
          status = @native.release_wrapped_key(@service_name, @payload)
          unless status == S::OK
            error = NativeErrors.map(status, :open, @identity, @native)
            quietly { Diagnostics::Log.operation_failed(@logger, RELEASE_OPERATION, error) }
          end
        rescue StandardError => e
          # Idle eviction ends the session anyway, and the payload is about to be gone.
          quietly { Diagnostics::Log.operation_failed(@logger, RELEASE_OPERATION, e) }
        ensure
          @payload.close
        end
      end

      def failed(status, phase)
        log_quietly(status)
        NativeErrors.map(status, phase, @identity, @native)
      end

      def on_success
        return unless @logged[:suspended] && @gate.synchronize { @logged.delete(:suspended) }

        quietly { Diagnostics::Log.native_key_access_resumed(@logger, @identity.to_s) }
      end

      def log_quietly(status)
        return if @logger.nil?

        key = @identity.to_s
        case status
        when S::SESSION_SUSPENDED
          once(:suspended) { Diagnostics::Log.native_key_access_suspended(@logger, key) }
        when S::ENCRYPTION_LIMIT_REACHED
          once(:encryption_limit) { Diagnostics::Log.native_encryption_limit_reached(@logger, key) }
        when S::KEY_ROTATION_REQUIRED
          remedy = wrapped? ? "The ring rotates to a new ephemeral key." : "Deploy a new key file at a higher version."
          once(:rotation_required) { Diagnostics::Log.native_key_rotation_required(@logger, key, remedy) }
        when S::PAYLOAD_EXPIRED
          once(:payload_expired) { Diagnostics::Log.native_payload_expired(@logger, key) }
        end
      end

      def once(flag, &)
        quietly(&) if @gate.synchronize { !@logged[flag] && (@logged[flag] = true) }
      end

      # The application's logger is run quietly: an error from it must never replace the error a call
      # is about to raise, nor fail a call that succeeded.
      def quietly
        yield
      rescue StandardError
        nil
      end
    end
  end
end
