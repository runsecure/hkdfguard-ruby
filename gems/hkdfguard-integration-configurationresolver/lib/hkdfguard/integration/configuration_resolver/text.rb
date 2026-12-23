# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # How text and keys are read, exactly as .NET reads them.
      module Text
        # .NET's char.IsWhiteSpace, which string.Trim removes: U+0009-U+000D, U+0020, U+0085, U+00A0
        # and the Zs, Zl and Zp characters. Ruby's strip removes only ASCII whitespace and NUL.
        WHITESPACE = "\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000"
        TRIM = /\A[#{WHITESPACE}]+|[#{WHITESPACE}]+\z/

        # The byte order marks a .NET StreamReader detects, longest first where one starts another.
        BOMS = [
          ["\xFF\xFE\x00\x00".b, Encoding::UTF_32LE], ["\x00\x00\xFE\xFF".b, Encoding::UTF_32BE],
          ["\xEF\xBB\xBF".b, Encoding::UTF_8], ["\xFF\xFE".b, Encoding::UTF_16LE], ["\xFE\xFF".b, Encoding::UTF_16BE]
        ].freeze

        module_function

        # The key of the item whose text is bytes [start, stop) of text (binary): its UTF-8, each
        # ill-formed sequence replaced with U+FFFD as .NET decodes it, trimmed as .NET trims.
        def item_key(text, start, stop)
          text.byteslice(start, stop - start).force_encoding(Encoding::UTF_8).scrub("\uFFFD").gsub(TRIM, "")
        end

        # data (bytes) as a .NET StreamReader that detects byte order marks reads it: a UTF-8,
        # UTF-16 or UTF-32 BOM selects that encoding and is dropped; without one the text is in
        # encoding, UTF-8 by default. Ill-formed input becomes U+FFFD.
        def decode_stream_text(data, encoding = nil)
          data = data.b
          bom, bom_encoding = BOMS.find { |mark, _| data.start_with?(mark) }
          data = data.byteslice(bom.bytesize..) if bom
          from = bom_encoding || (encoding ? Encoding.find(encoding.to_s) : Encoding::UTF_8)
          text = data.force_encoding(from)
          return text.scrub("\uFFFD") if from == Encoding::UTF_8

          text.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: "\uFFFD")
        end

        # text (a String or SecretBuffer) as binary UTF-8 bytes that can be searched, and whether
        # they are a copy the caller wipes. A binary, US-ASCII or UTF-8 String is used as its bytes
        # (a copy is made only to view it as binary); any other String is encoded to UTF-8.
        def utf8_of(text)
          case text
          when SecretBuffer then [text.read, true]
          when String
            return [text, false] if text.encoding == Encoding::BINARY

            # A copy of text's bytes that shares no buffer, so the caller's zero_memory of it is
            # complete: not text.b, which shares text's buffer (and would leave the caller's own
            # later wipe of text with a hidden copy it can't reach).
            bytes = if Plaintext::BYTE_ENCODINGS.include?(text.encoding)
                      [text].pack("a*")
                    else
                      text.encode(Encoding::UTF_8).force_encoding(Encoding::BINARY)
                    end
            [bytes, true]
          else raise ArgumentError, "Text must be a String or a HkdfGuard::SecretBuffer."
          end
        end

        # Whether text (binary) holds sequence at byte index, compared byte by byte without a copy.
        # The caller keeps index + sequence.bytesize within text.
        def at?(text, index, sequence)
          sequence.bytesize.times.all? { |offset| text.getbyte(index + offset) == sequence.getbyte(offset) }
        end
      end
      private_constant :Text
    end
  end
end
