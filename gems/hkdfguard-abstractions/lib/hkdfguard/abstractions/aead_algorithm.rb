# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # A small set of named values, each with the integer the native library and .NET use for it.
    class NamedValue
      attr_reader :value, :name

      def initialize(value, name, symbol)
        @value = value
        @name = name.freeze
        @symbol = symbol
        freeze
      end

      def to_sym = @symbol
      def to_s = name
      def inspect = "#<#{self.class.name} #{name}>"

      # The member for value: a member itself, its integer, its symbol, or its name (ignoring case, as
      # .NET's configuration binder does). Raises ArgumentError otherwise.
      def self.coerce(value)
        found = self::ALL.find do |member|
          member.equal?(value) || member.value == value || member.to_sym == value ||
            (value.is_a?(String) && member.name.casecmp?(value))
        end
        found || raise(ArgumentError, "Not #{self::ARTICLE} #{name.split('::').last}: #{value.inspect}.")
      end

      def self.valid?(value)
        coerce(value)
        true
      rescue ArgumentError
        false
      end

      private_class_method :new
    end

    # The AEAD a data encryption key is used with, for its whole life. A stored value doesn't record
    # it, so every reader of a key must be configured with the same one. The values are the native
    # library's HKDFGUARD_AEAD_* constants.
    class AeadAlgorithm < NamedValue
      ARTICLE = "an"
      # AES-256-GCM keyed by the DEK itself.
      AES_256_GCM = new(1, "Aes256Gcm", :aes_256_gcm)
      # ChaCha20-Poly1305 keyed by a subkey derived from the DEK.
      CHACHA20_POLY1305 = new(2, "ChaCha20Poly1305", :chacha20_poly1305)
      ALL = [AES_256_GCM, CHACHA20_POLY1305].freeze
    end

    # Where a ring's ephemeral keys keep their DEKs.
    class EphemeralKeyStorage < NamedValue
      ARTICLE = "an"
      # A random DEK in managed memory, with no KEK. The default.
      MANAGED = new(0, "Managed", :managed)
      # A DEK the native library generates, wraps under the service's KEK and keeps.
      NATIVE = new(1, "Native", :native)
      ALL = [MANAGED, NATIVE].freeze
    end
  end
end
