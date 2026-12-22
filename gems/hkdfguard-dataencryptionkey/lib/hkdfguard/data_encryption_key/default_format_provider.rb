# frozen_string_literal: true

module HkdfGuard
  module DataEncryptionKey
    # The enc::v<version>::<value> stored form, where value is the providers' value form: canonical
    # base64, copied in and out as it is, never decoded here. The version has exactly one spelling,
    # the decimal of a 32-bit integer with no sign but '-' and no leading zero. Stored values are
    # capped at max_encrypted_length characters (4096 by default, room for about 3 KB of UTF-8
    # plaintext): parse refuses anything longer before copying it, and format refuses to produce it.
    class DefaultFormatProvider
      include Abstractions::EncryptedFormatProvider

      DEFAULT_MAX_ENCRYPTED_LENGTH = 4096
      ENC_PREFIX = "enc"
      DELIMITER = "::"
      VERSION_PREFIX = "v"
      MARKER = "#{ENC_PREFIX}#{DELIMITER}#{VERSION_PREFIX}".freeze
      INT32 = (-(2**31))..((2**31) - 1)
      CANONICAL_VERSION = /\A-?(?:0|[1-9][0-9]*)\z/n
      BAD_FORMAT = "Invalid encrypted format. Expected '#{MARKER}<version>#{DELIMITER}<base64>'.".freeze
      NOT_CANONICAL = "Encrypted value is not a canonical value: padded standard base64 of at least 40 characters."

      Telemetry = Diagnostics::Telemetry::DATA_PROTECTION
      Names = Diagnostics::ActivityNames::DataProtection
      Attributes = Diagnostics::AttributeNames
      private_constant :Telemetry, :Names, :Attributes

      # The longest stored value, in characters, format will produce or parse will accept.
      attr_reader :max_encrypted_length

      def initialize(max_encrypted_length: DEFAULT_MAX_ENCRYPTED_LENGTH)
        unless max_encrypted_length.is_a?(Integer) && max_encrypted_length.positive?
          raise ArgumentError, "max_encrypted_length must be a positive Integer."
        end

        @max_encrypted_length = max_encrypted_length
      end

      # The stored form of value (the value form, as ASCII) under key_version.
      def format(key_version, value)
        Telemetry.in_span(Names::FORMAT_PROVIDER_FORMAT) do |span|
          Telemetry.log_sensitive_operation(
            span, Names::FORMAT_PROVIDER_FORMAT,
            Attributes::KEY_VERSION => key_version, Attributes::VALUE_LENGTH => value.bytesize
          )
          unless key_version.is_a?(Integer) && INT32.cover?(key_version)
            raise ArgumentError,
                  "The key version must be a 32-bit Integer."
          end

          formatted = "#{MARKER}#{key_version}#{DELIMITER}#{value.b}"
          if formatted.bytesize > max_encrypted_length
            raise ArgumentError, "The formatted value would be #{formatted.bytesize} characters, " \
                                 "over the #{max_encrypted_length}-character limit."
          end

          formatted.force_encoding(Encoding::UTF_8)
        end
      end

      # Whether value starts enc::v, as every stored value does - after any leading whitespace or
      # byte-order mark. parse still refuses those; but a protected value that picked one up in an
      # editor or a pipeline is a damaged protected value, to be reported, not a plain one to be
      # read as missing (which lets a lookup fall through to another source).
      def format_marker?(value)
        text = value.encoding == Encoding::BINARY ? value.dup.force_encoding(Encoding::UTF_8) : value
        text = text.scrub unless text.valid_encoding?
        Abstractions::Text.trim_start(Abstractions::Text.trim_start(text).sub(/\A\uFEFF+/, "")).start_with?(MARKER)
      end

      # The KeyTrackingValue in encrypted. Raises FormatError when it isn't in this format.
      def parse(encrypted)
        Telemetry.in_span(Names::FORMAT_PROVIDER_PARSE) do |span|
          log_length(span, Names::FORMAT_PROVIDER_PARSE, encrypted)
          version, value = parse_value(encrypted)
          Abstractions::KeyTrackingValue.new(key_version: version, value: value)
        end
      end

      # An upper bound on the bytes encrypted decrypts to. Raises FormatError as parse does.
      def max_decrypted_length(encrypted)
        Telemetry.in_span(Names::FORMAT_PROVIDER_GET_MAX_DECRYPTED_LENGTH) do |span|
          log_length(span, Names::FORMAT_PROVIDER_GET_MAX_DECRYPTED_LENGTH, encrypted)
          Abstractions::AeadValue.max_plaintext_length(parse_value(encrypted).last.bytesize)
        end
      end

      def inspect = "#<#{self.class.name} max #{max_encrypted_length}>"

      private

      def log_length(span, operation, encrypted)
        return unless Telemetry.enable_sensitive_logging

        Telemetry.log_sensitive_operation(span, operation, Attributes::ENCRYPTED_LENGTH => character_length(encrypted))
      end

      # [version, value], value checked canonical.
      def parse_value(encrypted)
        version, value = parse_segments(encrypted)
        raise FormatError, BAD_FORMAT if version.nil?
        raise FormatError, NOT_CANONICAL unless Abstractions::AeadValue.canonical?(value)

        [version, value]
      end

      # [version, value text] or nil. Shared by parse and max_decrypted_length, so both agree on
      # exactly what is well formed.
      def parse_segments(encrypted)
        raise ArgumentError, "encrypted must be a String." unless encrypted.is_a?(String)

        check_length(encrypted)
        bytes = encrypted.b
        prefix, rest = bytes.split(DELIMITER, 2)
        return nil if rest.nil? || prefix != ENC_PREFIX

        version_segment, value = rest.split(DELIMITER, 2)
        return nil if value.nil? || !version_segment.start_with?(VERSION_PREFIX)

        version = canonical_version(version_segment.byteslice(1..))
        version && [version, value]
      end

      # The version, when digits is its only spelling: no whitespace, '+', leading zero or "-0".
      def canonical_version(digits)
        return nil unless CANONICAL_VERSION.match?(digits) && digits != "-0"

        version = Integer(digits, 10)
        INT32.cover?(version) ? version : nil
      end

      def check_length(encrypted)
        return if encrypted.bytesize <= max_encrypted_length

        length = character_length(encrypted)
        return if length <= max_encrypted_length

        raise FormatError, "Encrypted value is #{length} characters, over the #{max_encrypted_length}-character limit."
      end

      # The length as .NET counts it (UTF-16 units) when the text is valid, else its bytes.
      def character_length(encrypted)
        return encrypted.bytesize if encrypted.ascii_only? || encrypted.encoding == Encoding::BINARY ||
                                     !encrypted.valid_encoding?

        Abstractions::Text.utf16_length(encrypted.encode(Encoding::UTF_8))
      end
    end
  end
end
