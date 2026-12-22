# frozen_string_literal: true

module HkdfGuard
  module Cache
    # Hands a JSON object's members to a SecretValueSink as keys, never as Strings: each value is
    # unescaped (or, for a number, true or false, copied) into a SecretBuffer, handed over, and wiped.
    module SecretJsonKeys
      module_function

      # When json (a binary String) is exactly one JSON object, hands each of its members over as a
      # key; anything else (plain text that merely starts like JSON included) hands nothing over.
      # The whole value is checked first, so malformed JSON never hands over part of its members.
      def try_set_keys(json, sink)
        return unless object?(json)

        set_keys(JsonScanner.new(json), sink, {})
      end

      # Hands each member of the object the scanner is at over as a key, leaving the scanner past its
      # end. A string is handed over as its UTF-8 bytes; a number, true or false as its JSON text;
      # null, an object, an array, an empty string, or a member whose name isn't a key a name can hold,
      # isn't. seen collects the member names, across every object handed over for one secret.
      # Raises InvalidDataError when a member name is in seen already.
      def set_keys(scanner, sink, seen, depth = 1)
        scanner.each_member(depth) do |start, stop|
          key = scanner.name(start, stop)
          # Not named: a key is part of a lookup name, logged only with sensitive logging on.
          raise InvalidDataError, "The secret holds a key more than once." if seen.key?(key)

          seen[key] = true
          if RemoteSecretCache.valid_key?(key) && %i[string number true false].include?(scanner.peek_kind)
            set_key(scanner, key, sink)
          else
            scanner.skip_value(depth)
          end
        end
      end

      def set_key(scanner, key, sink)
        start, stop = scanner.peek_kind == :string ? scanner.string_token : scanner.scalar_token
        sink.set_key_bytes(key, scanner.copy_value(start, stop))
      end
      private_class_method :set_key

      # One JSON object and nothing after it but whitespace.
      def object?(json)
        scanner = JsonScanner.new(json)
        return false unless scanner.peek_kind == :object

        scanner.skip_value(0)
        scanner.finish!
        true
      rescue JsonScanner::SyntaxError
        false
      end
      private_class_method :object?
    end
  end
end
