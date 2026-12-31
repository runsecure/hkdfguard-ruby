# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # Text rules shared across the gems, spelled exactly as the .NET port applies them.
    module Text
      UTF_8 = Encoding::UTF_8

      # What .NET's char.IsWhiteSpace accepts, and so what its Trim removes.
      WHITESPACE = "\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000"
      LEADING_WHITESPACE = /\A[#{WHITESPACE}]+/
      TRAILING_WHITESPACE = /[#{WHITESPACE}]+\z/

      module_function

      # text as valid UTF-8, or ArgumentError. Binary and US-ASCII strings are read as UTF-8 bytes;
      # any other encoding is converted. Never substitutes U+FFFD: two different names must never
      # give the same bytes.
      def strict_utf8(text, what)
        raise ArgumentError, "The #{what} must be a String." unless text.is_a?(String)

        utf8 = if [Encoding::BINARY, Encoding::US_ASCII, UTF_8].include?(text.encoding)
                 text.dup.force_encoding(UTF_8)
               else
                 text.encode(UTF_8)
               end
        raise ArgumentError, "The #{what} is not valid UTF-8 text." unless utf8.valid_encoding?

        utf8
      rescue EncodingError
        # No cause: Ruby's conversion error quotes the bytes it stopped at, part of a name.
        raise ArgumentError, "The #{what} is not valid UTF-8 text.", cause: nil
      end

      # text's UTF-8 bytes, binary, with only ASCII a-z upper-cased.
      def ascii_upcase_bytes(text)
        text.b.tr("a-z", "A-Z")
      end

      # text with .NET's whitespace removed from both ends.
      def trim(text)
        text.sub(LEADING_WHITESPACE, "").sub(TRAILING_WHITESPACE, "")
      end

      # text with .NET's whitespace removed from the start.
      def trim_start(text)
        text.sub(LEADING_WHITESPACE, "")
      end

      # The length of text as .NET counts it: UTF-16 code units.
      def utf16_length(text)
        text.each_codepoint.sum { |codepoint| codepoint > 0xFFFF ? 2 : 1 }
      end

      # UTF-8 bytes decoded as .NET's Encoding.UTF8 does: invalid sequences become U+FFFD.
      def decode_utf8(bytes)
        bytes.dup.force_encoding(UTF_8).scrub("\uFFFD")
      end
    end
  end
end
