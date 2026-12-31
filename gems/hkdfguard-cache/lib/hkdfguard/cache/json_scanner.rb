# frozen_string_literal: true

require "fiddle"
require "strscan"

module HkdfGuard
  module Cache
    # A strict JSON (RFC 8259) reader over a binary String, for text that holds secrets. It never
    # copies a value into a Ruby String: tokens are reported by their byte range, and #unescape copies
    # one string's value straight into a SecretBuffer. Strings must be valid UTF-8, as .NET's
    # Utf8JsonReader requires; nesting deeper than MAX_DEPTH is refused. Not thread-safe.
    class JsonScanner
      MAX_DEPTH = 64

      # Anything that isn't valid JSON, at a byte position. The message never quotes the text.
      class SyntaxError < StandardError
        attr_reader :position

        def initialize(position)
          @position = position
          super("Invalid JSON at byte #{position}.")
        end
      end

      WHITESPACE = /[ \t\n\r]+/n
      # A string's opening quote and every valid character after it: unescaped ASCII, an escape (a
      # surrogate only as half of an escaped pair), or one well-formed UTF-8 sequence.
      STRING_PREFIX = %r{"(?>[\x20\x21\x23-\x5B\x5D-\x7F]+|\\["\\/bfnrt]|
                        \\u(?:[dD][89abAB]\h\h\\u[dD][c-fC-F]\h\h|(?![dD][89a-fA-F])\h{4})|[\xC2-\xDF][\x80-\xBF]|
                        \xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]|
                        \xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2})*}nx
      STRING = /#{STRING_PREFIX}"/n
      NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/n
      # rubocop:disable Lint/BooleanSymbol -- the kinds of JSON token, not Ruby's booleans
      LITERALS = { true: "true", false: "false", null: "null" }.freeze
      KINDS = { 0x7B => :object, 0x5B => :array, 0x22 => :string, 0x2D => :number, 0x74 => :true, 0x66 => :false,
                0x6E => :null }.merge((0x30..0x39).to_h { |digit| [digit, :number] }).freeze
      # rubocop:enable Lint/BooleanSymbol
      ESCAPES = { 0x22 => 0x22, 0x5C => 0x5C, 0x2F => 0x2F, 0x62 => 0x08, 0x66 => 0x0C, 0x6E => 0x0A, 0x72 => 0x0D,
                  0x74 => 0x09 }.freeze
      private_constant :WHITESPACE, :STRING_PREFIX, :STRING, :NUMBER, :LITERALS, :KINDS, :ESCAPES

      # json: a binary String, read where it is - never copied, and never changed.
      def initialize(json)
        @json = json
        @scanner = StringScanner.new(json)
      end

      def position = @scanner.pos

      # The 0-based line and byte within it of position, as .NET reports a JSON error.
      def line_and_byte(position)
        line = 0
        line_start = 0
        while (newline = @json.byteindex("\n", line_start)) && newline < position
          line += 1
          line_start = newline + 1
        end
        [line, position - line_start]
      end

      # The kind of the next value (:object, :array, :string, :number, :true, :false, :null), nil at
      # the end of the text; whitespace before it is skipped. Raises SyntaxError for anything else.
      def peek_kind
        skip_whitespace
        return nil if @scanner.eos?

        KINDS.fetch(@json.getbyte(position)) { fail! }
      end

      # Reads the object that comes next, yielding each member's name as its token's byte range
      # [start, stop) - quotes included - with the scanner at its value, which the block must read.
      # depth is the object's own: 1 for the outermost.
      def each_member(depth = 1)
        open!(0x7B, depth)
        return if close?(0x7D)

        loop do
          skip_whitespace
          name = string_token
          skip_whitespace
          expect!(0x3A)
          yield(*name)
          break if next_or_close?(0x7D)
        end
      end

      # Reads the value that comes next, whatever it is; depth is that of the container it is in.
      def skip_value(depth)
        case peek_kind
        when :object then each_member(depth + 1) { skip_value(depth + 1) }
        when :array then skip_array(depth + 1)
        when :string then string_token
        else scalar_token
        end
      end

      # Reads the string that comes next; returns its byte range [start, stop), quotes included.
      def string_token
        skip_whitespace
        start = position
        return [start, position] if @scanner.skip(STRING)

        # The first byte that can't continue the string (after a backslash, the escape's letter, as .NET
        # reports it). Nothing in the message says what it was.
        at = start + (@scanner.match?(STRING_PREFIX) || 0)
        fail!(@json.getbyte(at) == 0x5C ? at + 1 : at)
      end

      # Reads the number, true, false or null that comes next; returns its byte range.
      def scalar_token
        kind = peek_kind
        start = position
        read = kind == :number ? @scanner.skip(NUMBER) : LITERALS.key?(kind) && @scanner.skip(LITERALS[kind])
        fail!(start) unless read
        [start, position]
      end

      # Raises SyntaxError unless only whitespace is left.
      def finish!
        skip_whitespace
        fail! unless @scanner.eos?
      end

      # The bytes of the token at [start, stop), copied into a new SecretBuffer: a string's unescaped
      # value, or anything else as it is.
      def copy_value(start, stop)
        return copy_raw(start, stop) unless @json.getbyte(start) == 0x22

        unescape(start + 1, stop - 1)
      end

      # The unescaped name in the string token at [start, stop), as a UTF-8 String. Names aren't secret.
      def name(start, stop)
        buffer = copy_value(start, stop)
        begin
          buffer.read.force_encoding(Encoding::UTF_8)
        ensure
          buffer.close
        end
      end

      # Raises SyntaxError at position (the current one by default).
      def fail!(at = position)
        raise SyntaxError, at
      end

      private

      def skip_whitespace = @scanner.skip(WHITESPACE)

      def open!(byte, depth)
        fail! if depth > MAX_DEPTH
        skip_whitespace
        expect!(byte)
      end

      def expect!(byte)
        fail! unless @json.getbyte(position) == byte
        @scanner.pos += 1
      end

      def close?(byte)
        skip_whitespace
        return false unless @json.getbyte(position) == byte

        @scanner.pos += 1
        true
      end

      # After a member or element: true at the container's end, false after a comma.
      def next_or_close?(byte)
        return true if close?(byte)

        expect!(0x2C)
        false
      end

      def skip_array(depth)
        open!(0x5B, depth)
        return if close?(0x5D)

        loop do
          skip_value(depth)
          break if next_or_close?(0x5D)
        end
      end

      def copy_raw(start, stop)
        buffer = SecretBuffer.new(stop - start)
        buffer.pointer[0, stop - start] = Fiddle::Pointer.to_ptr(@json) + start
        buffer
      end

      # Copies the bytes from..last straight into a buffer, unescaping on the way: never into a String.
      # The grammar has checked every escape, so nothing here can fail.
      def unescape(from, last)
        buffer = SecretBuffer.new(last - from)
        written = 0
        while from < last
          slash = @json.byteindex("\\", from)
          chunk_end = slash.nil? || slash > last ? last : slash
          buffer.pointer[written, chunk_end - from] = Fiddle::Pointer.to_ptr(@json) + from
          written += chunk_end - from
          from = chunk_end
          from, written = unescape_one(buffer, written, from) if from < last
        end
        buffer.truncate(written)
      end

      def unescape_one(buffer, written, from)
        escape = @json.getbyte(from + 1)
        unless escape == 0x75
          buffer.pointer[written] = ESCAPES.fetch(escape)
          return [from + 2, written + 1]
        end

        code_point, from = code_point(from)
        [from, write_utf8(buffer, written, code_point)]
      end

      # The code point of the \u escape at from (two, for a surrogate pair: the grammar admits no other
      # surrogate), and where the escape ends.
      def code_point(from)
        unit = hex4(from + 2)
        return [unit, from + 6] unless unit.between?(0xD800, 0xDBFF)

        [0x10000 + ((unit - 0xD800) << 10) + (hex4(from + 8) - 0xDC00), from + 12]
      end

      def hex4(at) = (0..3).reduce(0) { |value, i| (value << 4) | hex_digit(@json.getbyte(at + i)) }

      def hex_digit(byte) = byte <= 0x39 ? byte - 0x30 : (byte | 0x20) - 0x57

      def write_utf8(buffer, written, code_point)
        bytes = if code_point < 0x80 then [code_point]
                elsif code_point < 0x800 then [0xC0 | (code_point >> 6), 0x80 | (code_point & 0x3F)]
                elsif code_point < 0x10000
                  [0xE0 | (code_point >> 12), 0x80 | ((code_point >> 6) & 0x3F), 0x80 | (code_point & 0x3F)]
                else
                  [0xF0 | (code_point >> 18), 0x80 | ((code_point >> 12) & 0x3F), 0x80 | ((code_point >> 6) & 0x3F),
                   0x80 | (code_point & 0x3F)]
                end
        bytes.each_with_index { |byte, i| buffer.pointer[written + i] = byte }
        written + bytes.size
      end
    end
  end
end
