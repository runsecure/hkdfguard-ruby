# frozen_string_literal: true

module HkdfGuard
  module DataEncryptionKey
    # A data encryption key backed by a crypto provider, which holds the key material and does the
    # AEAD in the value form; this adds telemetry. Owns its provider: close closes it.
    #
    # It sets no limits of its own. A provider refuses to encrypt once its key has reached its
    # encryption budget or, for a key file or native ephemeral key, the native policy's age limit:
    # encrypt then raises EncryptionLimitReachedError, and decrypt keeps working. A ring holding this
    # key as an ephemeral version is told, so it can rotate early; the call still raises.
    class DataEncryptionKey
      include Abstractions::DataEncryptionKey

      Telemetry = Diagnostics::Telemetry::DATA_PROTECTION
      Names = Diagnostics::ActivityNames::DataProtection
      Attributes = Diagnostics::AttributeNames
      private_constant :Telemetry, :Names, :Attributes

      attr_reader :algorithm

      # Told when encrypt raises EncryptionLimitReachedError. Set by the key ring on its ephemeral
      # keys only, so key files never rotate early. Run quietly: the caller sees the original error.
      attr_accessor :encryption_limit_reached

      # provider holds the key and does the AEAD; owned from here on.
      def initialize(provider)
        raise ArgumentError, "provider is required." if provider.nil?

        @provider = provider
        @algorithm = provider.algorithm
        @closed = false
        @lock = Mutex.new
      end

      # The value form of plaintext (wiped) with aad.
      def encrypt(plaintext, aad = "")
        Telemetry.in_span(Names::KEY_WRAPPED_KEY_ENCRYPT) do |span|
          span.set_attribute(Attributes::ALGORITHM, algorithm.name)
          Telemetry.log_sensitive_operation(span, Names::KEY_WRAPPED_KEY_ENCRYPT,
                                            Attributes::AAD_LENGTH => aad.bytesize) do
            { Attributes::PLAINTEXT_LENGTH => Plaintext.bytesize(plaintext) }
          end
          @provider.encrypt(plaintext, aad)
        end
      rescue StandardError => e
        # The provider wipes plaintext on every path it reaches; this covers a tracer that failed
        # before it was called.
        Plaintext.wipe(plaintext)
        report_limit_quietly(e) if e.is_a?(EncryptionLimitReachedError)
        raise
      end

      # The plaintext in value, with aad, as a new SecretBuffer.
      def decrypt(value, aad = "")
        Telemetry.in_span(Names::KEY_WRAPPED_KEY_DECRYPT) do |span|
          span.set_attribute(Attributes::ALGORITHM, algorithm.name)
          Telemetry.log_sensitive_operation(
            span, Names::KEY_WRAPPED_KEY_DECRYPT,
            Attributes::VALUE_LENGTH => value.bytesize, Attributes::AAD_LENGTH => aad.bytesize
          )
          @provider.decrypt(value, aad)
        end
      end

      def value_length(plaintext_length) = @provider.value_length(plaintext_length)

      # Closes the provider. Safe to call more than once.
      def close
        @lock.synchronize do
          return nil if @closed

          @closed = true
        end
        @provider.close
        nil
      end

      def closed? = @closed

      def inspect = "#<#{self.class.name} #{algorithm.name}#{' closed' if closed?}>"

      private

      def report_limit_quietly(error)
        callback = encryption_limit_reached
        Quiet.run { callback&.call(error) }
      end
    end
  end
end
