# frozen_string_literal: true

module HkdfGuard
  module DataEncryptionKey
    # A data protector bound to a key ring and a name. Made only by KeyRing#create_protector, so every
    # one is bound to a real ring. The name's UTF-8 bytes are the AAD of every value, so a value
    # protected under one name fails to decrypt under another. encrypt uses the ring's current key
    # on every call; decrypt uses whichever version the stored value names.
    class DataProtector
      include Abstractions::DataProtector

      Telemetry = Diagnostics::Telemetry::DATA_PROTECTION
      Names = Diagnostics::ActivityNames::DataProtection
      Attributes = Diagnostics::AttributeNames
      private_constant :Telemetry, :Names, :Attributes

      attr_reader :name

      def initialize(name, key_ring, format_provider)
        @name = Abstractions::Text.strict_utf8(name, "protector name").freeze
        @aad = @name.b.freeze
        @key_ring = key_ring
        @format_provider = format_provider
      end
      private_class_method :new

      # The stored form of plaintext (wiped), under the ring's current key.
      def encrypt(plaintext)
        Telemetry.in_span(Names::PROTECTOR_ENCRYPT) do |span|
          Telemetry.log_sensitive_operation(
            span, Names::PROTECTOR_ENCRYPT,
            Attributes::NAME => name, Attributes::PLAINTEXT_LENGTH => Plaintext.bytesize(plaintext)
          )
          version, key = @key_ring.current
          @format_provider.format(version, key.encrypt(plaintext, @aad))
        end
      rescue StandardError
        Plaintext.wipe(plaintext)
        raise
      end

      # The text in encrypted, as a UTF-8 String the caller should wipe.
      def decrypt(encrypted)
        buffer = decrypt_bytes(encrypted)
        begin
          Plaintext.buffer_to_text(buffer)
        ensure
          buffer.close
        end
      end

      # The plaintext in encrypted as a new SecretBuffer.
      def decrypt_bytes(encrypted)
        Telemetry.in_span(Names::PROTECTOR_DECRYPT) do |span|
          Telemetry.log_sensitive_operation(
            span, Names::PROTECTOR_DECRYPT,
            Attributes::NAME => name, Attributes::ENCRYPTED_LENGTH => encrypted.to_s.length
          )
          parsed = @format_provider.parse(encrypted)
          @key_ring.get(parsed.key_version).decrypt(parsed.value, @aad)
        end
      end

      def max_decrypted_length(encrypted) = @format_provider.max_decrypted_length(encrypted)

      def inspect = "#<#{self.class.name} #{name.inspect}>"
    end
  end
end
