# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # A native call's outcome: its status, and on OK its output - a String for a value, payload or
      # wrapped secret; a SecretBuffer, which the caller closes, for a plaintext or a secret.
      Result = Data.define(:status, :output) do
        def ok? = status == NativeStatus::OK
      end

      # The rules every native call follows, around a native API (FiddleApi, or a fake in tests):
      # - A string the header calls invalid - nil, one with a NUL, one that isn't UTF-8 - is refused
      #   with ArgumentError before any native call.
      # - A call into a group the library lacks returns NOT_SUPPORTED without calling native code.
      # - Every input is copied into memory Ruby's collector never moves, as the call runs without the
      #   interpreter lock - or, when it is a SecretBuffer (a wrapped payload, say), used where it is;
      #   every output is allocated here, sized as the header says.
      # - A count outside 0..capacity on OK breaks the native contract: the output is wiped and
      #   CryptographicError raised. On any other status the output is wiped and dropped.
      # - Plaintext is taken as HkdfGuard::Plaintext takes it, and wiped.
      class NativeBinding
        AEAD_OVERHEAD = 28
        AEAD_MAX_PLAINTEXT_LENGTH = 1_610_612_705
        SECRET_MAX_LENGTH = 256
        SECRET_NAME_MAX_LENGTH = 64
        SECRET_WRAPPED_MAX_LENGTH = 510
        WRAPPED_MAX_LENGTH = 284

        # HKDFGUARD_AEAD_VALUE_LEN(n): the value's characters for an n-byte plaintext, without the NUL
        # encrypt also writes.
        def self.aead_value_length(plaintext_length)
          unless plaintext_length.is_a?(Integer) && plaintext_length.between?(0, AEAD_MAX_PLAINTEXT_LENGTH)
            raise ArgumentError, "The plaintext length must be between 0 and #{AEAD_MAX_PLAINTEXT_LENGTH}."
          end

          4 * ((plaintext_length + AEAD_OVERHEAD + 2) / 3)
        end

        def initialize(api)
          @api = api
        end

        def capabilities = @api.capabilities

        # hkdfguard_encrypt: the value of plaintext under the key file's DEK, bound to aad.
        def encrypt(service, key_file_path, algorithm, aad, plaintext)
          strings(service: service, key_file_path: key_file_path) do |s, p|
            seal(NativeCapabilities::AEAD, "hkdfguard_encrypt", aad, plaintext) do |a, a_len, pt, pt_len, out, len|
              @api.encrypt(s, p, algorithm_value(algorithm), a, a_len, pt, pt_len, out, len)
            end
          end
        end

        # hkdfguard_decrypt: the plaintext in value (ASCII, no NUL) as a SecretBuffer.
        def decrypt(service, key_file_path, algorithm, aad, value)
          strings(service: service, key_file_path: key_file_path) do |s, p|
            unseal(NativeCapabilities::AEAD, "hkdfguard_decrypt", aad, value) do |a, a_len, v, v_len, out, len|
              @api.decrypt(s, p, algorithm_value(algorithm), a, a_len, v, v_len, out, len)
            end
          end
        end

        # hkdfguard_generate_and_wrap_dek: a new DEK, wrapped under the service's KEK. The DEK never
        # crosses the ABI, and the payload isn't secret: it opens only through the KEK.
        def generate_and_wrap_dek(service)
          strings(service: service) do |s|
            next not_supported unless has?(NativeCapabilities::WRAPPED)

            call_out(WRAPPED_MAX_LENGTH, "hkdfguard_generate_and_wrap_dek", secret: false) do |out, len|
              @api.generate_and_wrap_dek(s, out, len)
            end
          end
        end

        # hkdfguard_encrypt_wrapped: encrypt with the DEK in payload.
        def encrypt_wrapped(service, payload, algorithm, aad, plaintext)
          strings(service: service) do |s|
            with_input(payload) do |w, w_len|
              seal(NativeCapabilities::WRAPPED, "hkdfguard_encrypt_wrapped", aad,
                   plaintext) do |a, a_len, pt, pt_len, out, len|
                @api.encrypt_wrapped(s, w, w_len, algorithm_value(algorithm), a, a_len, pt, pt_len, out, len)
              end
            end
          end
        end

        # hkdfguard_decrypt_wrapped: decrypt with the DEK in payload.
        def decrypt_wrapped(service, payload, algorithm, aad, value)
          strings(service: service) do |s|
            with_input(payload) do |w, w_len|
              unseal(NativeCapabilities::WRAPPED, "hkdfguard_decrypt_wrapped", aad,
                     value) do |a, a_len, v, v_len, out, len|
                @api.decrypt_wrapped(s, w, w_len, algorithm_value(algorithm), a, a_len, v, v_len, out, len)
              end
            end
          end
        end

        # hkdfguard_wrapped_key_release: ends this identity's session for payload now. OK also when
        # there was none. Returns the status.
        def release_wrapped_key(service, payload)
          strings(service: service) do |s|
            next NativeStatus::NOT_SUPPORTED unless has?(NativeCapabilities::WRAPPED)

            with_input(payload) { |w, w_len| @api.wrapped_key_release(s, w, w_len) }
          end
        end

        # hkdfguard_open_secret_file: a protected-secret file's payload, read with the native
        # ownership and permission checks, not unwrapped. Linux only.
        def open_secret_file(path)
          strings(path: path) do |p|
            next not_supported unless has?(NativeCapabilities::SECRETS)

            call_out(SECRET_WRAPPED_MAX_LENGTH, "hkdfguard_open_secret_file", secret: false) do |out, len|
              @api.open_secret_file(p, out, len)
            end
          end
        end

        # hkdfguard_unwrap_secret: a protected secret, bound to its service and name, as a SecretBuffer.
        def unwrap_secret(service, secret_name, wrapped)
          strings(service: service, secret_name: secret_name) do |s, n|
            next not_supported unless has?(NativeCapabilities::SECRETS)

            with_input(wrapped) do |w, w_len|
              call_out(SECRET_MAX_LENGTH, "hkdfguard_unwrap_secret", secret: true) do |out, len|
                @api.unwrap_secret(s, n, w, w_len, out, len)
              end
            end
          end
        end

        # hkdfguard_harden_process_with_flags. Returns the status.
        def harden_process(flags)
          has?(NativeCapabilities::HARDENING) ? @api.harden_process(flags) : NativeStatus::NOT_SUPPORTED
        end

        private

        def has?(group) = NativeCapabilities.has?(@api.capabilities, group)

        def not_supported = Result.new(status: NativeStatus::NOT_SUPPORTED, output: nil)

        def algorithm_value(algorithm) = Abstractions::AeadAlgorithm.coerce(algorithm).value

        # Encrypts plaintext (wiped) into a value String.
        def seal(group, function, aad, plaintext)
          Plaintext.consume(plaintext) do |bytes|
            next not_supported unless has?(group)

            capacity = self.class.aead_value_length(bytes.bytesize) + 1
            with_input(aad) do |a, a_len|
              with_input(bytes) do |pt, pt_len|
                call_out(capacity, function, secret: false) { |out, len| yield a, a_len, pt, pt_len, out, len }
              end
            end
          end
        end

        # Decrypts value into a SecretBuffer, sized for the largest plaintext a value that long holds.
        def unseal(group, function, aad, value)
          return not_supported unless has?(group)

          capacity = Abstractions::AeadValue.max_plaintext_length(value.bytesize)
          with_input(aad) do |a, a_len|
            with_input(value) do |v, v_len|
              call_out(capacity, function, secret: true) { |out, len| yield a, a_len, v, v_len, out, len }
            end
          end
        end

        # Runs the call with an output of capacity bytes and its in/out length, and holds the native
        # side to its contract.
        # output is closed in ensure, not a rescue, unless it is handed over: Timeout's default
        # exception, Thread#kill and Interrupt aren't StandardErrors, and may arrive once the native
        # side has written the plaintext.
        def call_out(capacity, function, secret:)
          output = SecretBuffer.new(capacity)
          result = nil
          begin
            length = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
            length[0, 4] = [capacity].pack("l")
            status = yield output.pointer, length
            result = complete(status, length[0, 4].unpack1("l"), output, capacity, function, secret)
          ensure
            output.close unless result&.output.equal?(output)
          end
        end

        def complete(status, written, output, capacity, function, secret)
          return Result.new(status: status, output: nil) unless status == NativeStatus::OK
          if written.negative? || written > capacity
            raise CryptographicError,
                  "#{function} reported #{written} bytes written into a #{capacity}-byte buffer; the result was " \
                  "discarded."
          end

          output.truncate(written)
          return Result.new(status: status, output: output) if secret

          Result.new(status: status, output: output.read)
        end

        # Yields each string as a NUL-terminated UTF-8 C string in unmovable memory.
        def strings(**named)
          # Built up one by one, so the ensure closes those made before a later one is refused.
          buffers = []
          named.each { |name, value| buffers << c_string(value, name) } # rubocop:disable Style/MapIntoArray
          yield(*buffers.map(&:pointer))
        ensure
          buffers.each(&:close)
        end

        def c_string(value, name)
          raise ArgumentError, "#{name} is required." if value.nil?

          utf8 = Abstractions::Text.strict_utf8(value, name.to_s)
          raise ArgumentError, "The #{name} contains a NUL character." if utf8.include?("\0")

          SecretBuffer.from(utf8.b << "\0")
        end

        # Yields the input's memory and length: a SecretBuffer's own, or a String's bytes copied into
        # unmovable memory (with no other copy made), wiped after.
        def with_input(input)
          return yield(input.pointer, input.bytesize) if input.is_a?(SecretBuffer)

          buffer = SecretBuffer.from(input, keep_source: true)
          begin
            yield buffer.pointer, input.bytesize
          ensure
            buffer.close
          end
        end
      end
    end
  end
end
