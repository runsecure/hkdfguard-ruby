# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # The value form every crypto provider speaks (native spec §3.4): base64(nonce(12) ‖ ciphertext ‖
    # tag(16)) in the standard alphabet, padded and canonical, as ASCII with no NUL and no whitespace.
    # It is exactly the text after enc::v<n>::, the same for both algorithms.
    module AeadValue
      NONCE_LENGTH = 12
      TAG_LENGTH = 16
      OVERHEAD = NONCE_LENGTH + TAG_LENGTH
      # The shortest value: an empty plaintext's.
      MIN_LENGTH = 40
      # .NET's Array.MaxLength: the longest value any port produces.
      MAX_LENGTH = 0x7FFFFFC7

      ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
      ALPHABET_ONLY = %r{\A[A-Za-z0-9+/]*\z}n
      # Each byte's 6-bit value in the alphabet, or -1.
      SEXTETS = Array.new(256, -1).tap { |table| ALPHABET.each_byte.with_index { |byte, i| table[byte] = i } }.freeze

      module_function

      # The value's length for plaintext_length bytes: 4 * ((n + 30) / 3).
      def length(plaintext_length)
        raise ArgumentError, "The plaintext length must be a non-negative Integer." unless
          plaintext_length.is_a?(Integer) && !plaintext_length.negative?

        length = 4 * ((plaintext_length + 30) / 3)
        raise ArgumentError, "The value would be too large." if length > MAX_LENGTH

        length
      end

      # An upper bound on the plaintext in a value of value_length bytes: max(0, m / 4 * 3 - 28).
      def max_plaintext_length(value_length)
        [0, (value_length / 4 * 3) - OVERHEAD].max
      end

      # Whether value is canonical, as the native library accepts it: at least 40 characters, a
      # multiple of 4, only the standard alphabet with '=' padding at the end alone, and zero bits
      # after the last encoded byte.
      def canonical?(value)
        bytes = value.b
        size = bytes.bytesize
        return false if size < MIN_LENGTH || (size % 4).positive?
        return false unless ALPHABET_ONLY.match?(bytes.byteslice(0, size - 2))

        last_two_canonical?(bytes.getbyte(size - 3), bytes.getbyte(size - 2), bytes.getbyte(size - 1))
      end

      # The value of a sealed message, nonce ‖ ciphertext ‖ tag, as an ASCII String.
      def encode(sealed_message)
        raise ArgumentError, "A sealed message is at least the nonce and the tag." if sealed_message.bytesize < OVERHEAD

        [sealed_message].pack("m0").force_encoding(Encoding::US_ASCII)
      end

      # The sealed message in a canonical value, or nil when it isn't canonical.
      def decode(value)
        return nil unless canonical?(value)

        value.b.unpack1("m0")
      end

      # "==" ends a value with one byte in its last block, "x=" with two, "xx" with three; the bits
      # after the last encoded byte must be zero.
      def last_two_canonical?(third, second, last)
        return sextet(second) >= 0 && sextet(last) >= 0 if last != 0x3D
        return sextet(third).nobits?(0x0F) if second == 0x3D

        x = sextet(second)
        x >= 0 && x.nobits?(0x03)
      end
      private_class_method :last_two_canonical?

      def sextet(byte) = SEXTETS[byte]
      private_class_method :sextet
    end
  end
end
