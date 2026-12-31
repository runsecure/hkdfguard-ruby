# frozen_string_literal: true

module HkdfGuard
  # How every HkdfGuard API takes and gives plaintext.
  #
  # Taken: a SecretBuffer, or a String. Either is wiped in place before the call returns or raises
  # (.NET's "Encrypt consumes its plaintext"), except a frozen String, which can't be. A binary,
  # US-ASCII or UTF-8 String is used as its bytes; a String in any other encoding is encoded to UTF-8
  # first, as .NET encodes a char span.
  #
  # Given: a SecretBuffer, or - for text - a UTF-8 String the caller should wipe with
  # ArrayUtility.zero_memory when done with it.
  module Plaintext
    BYTE_ENCODINGS = [Encoding::BINARY, Encoding::US_ASCII, Encoding::UTF_8].freeze

    module_function

    # Yields plaintext's bytes as a binary String, then wipes plaintext and any copy made, even when
    # the block raises. Returns the block's result.
    def consume(plaintext, &)
      case plaintext
      when SecretBuffer then consume_buffer(plaintext, &)
      when String then consume_string(plaintext, &)
      else raise ArgumentError, "Plaintext must be a String or a HkdfGuard::SecretBuffer."
      end
    end

    # The byte count consume would yield for plaintext. A String in another encoding is converted to
    # count it, and the converted copy is wiped. Raises ArgumentError, quoting none of its bytes, when
    # it can't be converted.
    def bytesize(plaintext)
      case plaintext
      when SecretBuffer then plaintext.bytesize
      when String
        return plaintext.bytesize if BYTE_ENCODINGS.include?(plaintext.encoding)

        converted = to_utf8(plaintext)
        converted.bytesize
      else raise ArgumentError, "Plaintext must be a String or a HkdfGuard::SecretBuffer."
      end
    ensure
      ArrayUtility.zero_memory(converted)
    end

    # Wipes plaintext as consume would, without reading it: for a failure before consume was reached.
    def wipe(plaintext)
      case plaintext
      when SecretBuffer then plaintext.wipe unless plaintext.closed?
      when String then ArrayUtility.zero_memory(plaintext)
      end
      nil
    end

    # The UTF-8 text in decrypted bytes, as .NET decodes it (an invalid sequence becomes U+FFFD).
    # Takes ownership of bytes: it becomes the result when it is valid UTF-8, and is wiped otherwise.
    def to_text(bytes)
      bytes.force_encoding(Encoding::UTF_8)
      return bytes if bytes.valid_encoding?

      text = bytes.scrub("\uFFFD")
      ArrayUtility.zero_memory(bytes)
      text
    end

    # The UTF-8 text in a SecretBuffer, which is left as it was.
    def buffer_to_text(buffer)
      to_text(buffer.read)
    end

    def consume_buffer(buffer, &)
      buffer.with_bytes(&)
    ensure
      buffer.wipe unless buffer.closed?
    end
    private_class_method :consume_buffer

    def consume_string(string, &)
      return consume_converted(string, &) unless BYTE_ENCODINGS.include?(string.encoding)
      return yield string.b if string.frozen?

      encoding = string.encoding
      begin
        yield string.force_encoding(Encoding::BINARY)
      ensure
        ArrayUtility.zero_memory(string)
        string.force_encoding(encoding)
      end
    end
    private_class_method :consume_string

    def consume_converted(string)
      converted = to_utf8(string).force_encoding(Encoding::BINARY)
      yield converted
    ensure
      ArrayUtility.zero_memory(converted)
      ArrayUtility.zero_memory(string)
    end
    private_class_method :consume_converted

    # string encoded to UTF-8. Ruby's conversion errors quote the bytes they stopped at - plaintext,
    # which a span would then record - so they are replaced, with no cause attached, by one that
    # names only the encoding.
    def to_utf8(string)
      string.encode(Encoding::UTF_8)
    rescue EncodingError
      raise ArgumentError.new("The plaintext isn't valid #{string.encoding} text, or holds a character UTF-8 " \
                              "can't."), cause: nil
    end
    private_class_method :to_utf8
  end
end
