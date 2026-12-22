# frozen_string_literal: true

module HkdfGuard
  module EncryptedConfiguration
    # A configuration source whose values can also be read as protected secrets. Wraps any object
    # read with [] - a Hash, ENV, a FlatConfiguration - and passes every other call through to it
    # unchanged. A value in the protected format (enc::v<version>::<base64>, in the ring's format) is
    # revealed by #decrypt / #decrypt_bytes under the same configuration key it is stored under.
    #
    # Configuration only ever holds formatted ciphertext: every lookup decrypts fresh from the source,
    # keeping nothing, so a reloaded source takes effect at once. Each value is bound to its own
    # configuration key (ProtectedConfigurationPurpose.for(key)): a value moved to another key fails
    # authentication rather than decrypting.
    #
    # A key whose value isn't in the protected format at all - a plain setting such as a host name -
    # is reported missing (nil), as a key with no value is, so this can sit in a
    # ProtectedCacheCollection beside sources that hold those values, and a plain value is never
    # mistaken for a secret. A protected value that doesn't decrypt - altered, moved from another key,
    # under a key the ring doesn't hold - still raises. So does one marked as protected (starting
    # enc::v, in the default format) that doesn't parse - cut short, say: FormatError. With a format
    # provider of your own, define format_marker? to get the same; without it, a value that doesn't
    # parse is taken for a plain one.
    class ProtectedConfiguration < SimpleDelegator
      include Abstractions::ProtectedReadOnlyCache

      Telemetry = Diagnostics::Telemetry::ENCRYPTED_CONFIGURATION
      DECRYPT = Diagnostics::ActivityNames::EncryptedConfiguration::DECRYPT
      private_constant :Telemetry, :DECRYPT

      attr_reader :key_ring

      # source: any object read with []. key_ring: a DataEncryptionKey::KeyRing (any object with
      # create_protector and format_marker?).
      def initialize(source, key_ring)
        raise ArgumentError, "The configuration source must respond to []." unless source.respond_to?(:[])
        unless key_ring.respond_to?(:create_protector) && key_ring.respond_to?(:format_marker?)
          raise ArgumentError, "A key ring is required."
        end

        super(source)
        @key_ring = key_ring
      end

      def source = __getobj__

      # The text protected under key, as a UTF-8 String the caller should wipe; nil when key has no
      # value or a plain one.
      def decrypt(key)
        reveal(key) { |protector, value| protector.decrypt(value) }
      end

      # The bytes of the text protected under key (its UTF-8 encoding), as a SecretBuffer the caller
      # closes; nil when key has no value or a plain one.
      def decrypt_bytes(key)
        reveal(key) { |protector, value| SecretBuffer.from(protector.decrypt(value)) }
      end

      # An upper bound on the bytes protected under key; nil when key has no value or a plain one.
      def max_decrypted_length(key) = protected_value(key)&.last

      def inspect = "#<#{self.class.name} #{source.class.name}>"

      private

      def reveal(key)
        Telemetry.in_span(DECRYPT) do |span|
          Telemetry.log_sensitive_operation(span, DECRYPT, Diagnostics::AttributeNames::NAME => key.to_s)
          protector, value, = protected_value(key)
          protector && yield(protector, value)
        end
      end

      # [protector, value, max length] for key's value if it is in the protected format; nil when it
      # has no value, or a plain one: unmarked, and the format provider doesn't parse it.
      def protected_value(key)
        raise ArgumentError, "A configuration key is required." if key.nil?

        value = source[key]
        return nil unless value.is_a?(String)

        # Bound to this one key, so a value copied in from another key fails its tag check.
        protector = @key_ring.create_protector(Abstractions::ProtectedConfigurationPurpose.for(key))
        [protector, value, protector.max_decrypted_length(value)]
      rescue FormatError
        # A value marked as protected that doesn't parse (cut short, edited, too long) is damaged, and
        # that is raised: read as missing, a lookup would fall through to another source.
        raise if @key_ring.format_marker?(value)

        nil
      end
    end
  end
end
