# frozen_string_literal: true

module HkdfGuard
  module Cache
    # Takes a secret out of a JSON response body before anything turns it into a String. The named
    # string property is unescaped (and base64-decoded, for a binary property) straight into a
    # SecretBuffer and handed to a SecretValueSink, and what's returned is the same body with that
    # value replaced by "" - for a client to parse as usual, holding nothing secret. The body is wiped.
    #
    # Unlike .NET, anything but whitespace after the body's object is refused.
    module SecretJsonBody
      # The largest body accepted: far beyond any secret store's response, so a larger one is refused.
      MAX_BODY_LENGTH = 1024 * 1024

      # What one read looks for (a text, and maybe a base64, property; or with no text property every
      # member as a key), where it goes (a sink, or with none kept in extracted) and what it has found so far.
      Target = Struct.new(:text_property, :base64_property, :sink, :secrets, :keys, :handed_over, :extracted)
      private_constant :Target

      module_function

      # Hands the value of body's text_property (as UTF-8 bytes, with
      # SecretValueSink#set_bytes_with_json_keys, so a JSON object's members are keys too) or
      # base64_property (as the bytes it encodes, whole) to sink, and returns the body with both values
      # replaced by "". The properties are looked for in the object reached through object_path's
      # property names - %w[data data] for {"data":{"data":{"value":"..."}}}; a path that leads to no
      # object, or a missing, null or empty property, hands nothing over. body (a String) is wiped,
      # unless frozen.
      #
      # Raises InvalidDataError when body isn't a JSON object, is MAX_BODY_LENGTH bytes or more, holds
      # more than one non-empty secret value or a base64 value that isn't base64, or the text value is
      # a JSON object holding a member name more than once.
      def capture(body, sink, text_property, base64_property = nil, object_path: [])
        raise ArgumentError, "text_property is required." if text_property.nil? || text_property.empty?

        read(body, sink, object_path, Target.new(text_property, base64_property, sink, [], {}, false))
      end

      # Takes the value of body's property, in the object reached through object_path, out as it is -
      # unescaped, but not decoded - into a SecretBuffer the caller closes, for a store whose value
      # must be checked (against a checksum, say) before it is handed over. Returns that buffer (nil
      # for a missing, null or empty property) and the body with the value replaced by "". body is
      # wiped, unless frozen.
      #
      # Raises InvalidDataError as capture does.
      def extract(body, property, object_path: [])
        raise ArgumentError, "property is required." if property.nil? || property.empty?

        target = Target.new(property, nil, nil, [], {}, false, nil)
        redacted = read(body, nil, object_path, target, extracting: true)
        [target.extracted, redacted]
      rescue StandardError
        target&.extracted&.close
        raise
      end

      # Hands each member of the object reached through object_path to sink as a key, as
      # SecretValueSink#set_bytes_with_json_keys describes - for a store whose secrets are sets of
      # keys, such as HashiCorp Vault's KV: %w[data data] for
      # {"data":{"data":{"username":"...","password":"..."}}}. A path that leads to no object hands
      # nothing over. body is wiped, unless frozen. Returns nil.
      #
      # required_object (optional) is the path of an object body must hold - the envelope every success
      # response from the real store has, such as %w[data metadata] for Vault's KV version 2 - so a body
      # without it is refused rather than read as a secret with no keys.
      #
      # Raises InvalidDataError when body isn't a JSON object or is MAX_BODY_LENGTH bytes or more, the
      # object holds a member name more than once, or there is no object at required_object.
      def capture_keys(body, sink, object_path, required_object: nil)
        read(body, sink, object_path, Target.new(nil, nil, sink, [], {}, false), required_object: required_object)
        nil
      end

      def read(body, sink, object_path, target, extracting: false, required_object: nil)
        check_arguments(body, sink, object_path, extracting: extracting)
        object_path = object_path.map(&:to_s)
        json = body.frozen? ? body.b : body
        encoding = json.encoding
        json.force_encoding(Encoding::BINARY)
        parse(json, object_path, target, required_object)
      ensure
        # A body refused before it was read (one too long) is wiped too.
        ArrayUtility.zero_memory(json || (body if body.is_a?(String)))
        json.force_encoding(encoding) if encoding
      end
      private_class_method :read

      def check_arguments(body, sink, object_path, extracting:)
        raise ArgumentError, "A response body (a String) is required." unless body.is_a?(String)
        raise ArgumentError, "A SecretValueSink is required." unless extracting || sink.is_a?(SecretValueSink)
        raise ArgumentError, "object_path must be an Array of property names." unless object_path.is_a?(Array)
        raise ArgumentError, "A property name in the path is nil or empty." if object_path.any? { |n| n.to_s.empty? }
        return if body.bytesize < MAX_BODY_LENGTH

        raise InvalidDataError, "The response body is #{MAX_BODY_LENGTH} bytes or more."
      end
      private_class_method :check_arguments

      def parse(json, object_path, target, required_object)
        scanner = JsonScanner.new(json)
        begin
          raise InvalidDataError, "The response body isn't a JSON object." unless scanner.peek_kind == :object
          unless required_object.nil? || object_at?(JsonScanner.new(json), required_object, 1)
            raise InvalidDataError, "The response body has no '#{required_object.join('.')}' object."
          end

          read_object(scanner, object_path, target, 1)
          scanner.finish!
        rescue JsonScanner::SyntaxError => e
          line, byte = scanner.line_and_byte(e.position)
          # Not chained: nothing in it quotes the body, but nothing gains from the cause either.
          raise InvalidDataError, "The response body isn't valid JSON (at byte #{byte} of line #{line}).", cause: nil
        end
        target.text_property.nil? ? nil : redact(json, target.secrets)
      end
      private_class_method :parse

      # Whether the object the scanner is at holds an object at path's property names. Reads no values,
      # and may leave the scanner anywhere.
      def object_at?(scanner, path, depth)
        return true if path.empty?

        scanner.each_member(depth) do |start, stop|
          if name_if_short(scanner, start, stop, path.take(1)) == path[0] && scanner.peek_kind == :object
            return object_at?(scanner, path.drop(1), depth + 1)
          end

          scanner.skip_value(depth)
        end
        false
      end
      private_class_method :object_at?

      # Reads the members of the object the scanner is at, descending object_path.
      def read_object(scanner, object_path, target, depth)
        if object_path.empty? && target.text_property.nil?
          return SecretJsonKeys.set_keys(scanner, target.sink, target.keys, depth)
        end

        scanner.each_member(depth) do |start, stop|
          if object_path.empty?
            read_property(scanner, start, stop, target, depth)
          else
            read_path_member(scanner, start, stop, object_path, target, depth)
          end
        end
      end
      private_class_method :read_object

      def read_path_member(scanner, start, stop, object_path, target, depth)
        name = name_if_short(scanner, start, stop, [object_path[0]])
        parent = name == object_path[0]
        refuse_other_case(name, object_path[0], nil) unless parent
        if parent && scanner.peek_kind == :object
          read_object(scanner, object_path.drop(1), target, depth + 1)
        else
          scanner.skip_value(depth)
        end
      end
      private_class_method :read_path_member

      # Reads the member whose name is at [start, stop), in the object holding the secret.
      def read_property(scanner, start, stop, target, depth)
        name = name_if_short(scanner, start, stop, [target.text_property, target.base64_property])
        text = name == target.text_property
        base64 = !text && !target.base64_property.nil? && name == target.base64_property
        refuse_other_case(name, target.text_property, target.base64_property) unless text || base64
        return scanner.skip_value(depth) unless (text || base64) && scanner.peek_kind == :string

        token = scanner.string_token
        hand_over_once(scanner, token, base64, target) if token[1] - token[0] > 2
        target.secrets << token
      end
      private_class_method :read_property

      def hand_over_once(scanner, token, base64, target)
        raise InvalidDataError, "The response body holds more than one secret value." if target.handed_over

        buffer = scanner.copy_value(*token)
        target.sink.nil? ? target.extracted = buffer : hand_over(buffer, base64, target.sink)
        target.handed_over = true
      end
      private_class_method :hand_over_once

      # The member name at [start, stop), unescaped, when it could be one of expected (escaped, a
      # character is at most 6 bytes); nil when it is too long to be. Names aren't secret.
      def name_if_short(scanner, start, stop, expected)
        longest = expected.compact.map(&:length).max
        stop - start - 2 <= 6 * longest ? scanner.name(start, stop) : nil
      end
      private_class_method :name_if_short

      # A property name that is one of the expected ones in another case ("Value" for "value") is
      # refused: matched exactly, it would be passed over, and a client that matches names ignoring
      # case would read the secret from it into a String. No store sends one, so it means the body
      # isn't what this was written for.
      def refuse_other_case(name, expected, also_expected)
        return if name.nil?

        match = [expected, also_expected].compact.find { |candidate| name.casecmp?(candidate) }
        return if match.nil?

        raise InvalidDataError, "The response body has a property '#{name}', which differs from '#{match}' only in " \
                                "case; refusing it rather than leave a secret in it unprotected."
      end
      private_class_method :refuse_other_case

      def hand_over(buffer, base64, sink)
        return sink.set_bytes_with_json_keys(buffer) unless base64

        begin
          decoded = buffer.with_bytes { |text| text.unpack1("m0") }
        rescue ArgumentError
          raise InvalidDataError, "The response body's binary secret value isn't base64.", cause: nil
        end
        sink.set_bytes(decoded)
      ensure
        buffer.close
        ArrayUtility.zero_memory(decoded)
      end
      private_class_method :hand_over

      # The body with each secret value's token (its quotes included) replaced by "".
      #
      # The kept ranges are copied straight from json with bytesplice, never through a substring: a
      # byteslice running to json's end shares json's buffer (or, for a short body, copies all of
      # it), so wiping json afterwards would zero only a copy and leave the secret in the other.
      # redacted takes json's encoding so the two are always compatible; every offset is at a quote
      # or an end, so on a character boundary.
      def redact(json, secrets)
        redacted = String.new(capacity: json.bytesize, encoding: json.encoding)
        from = 0
        secrets.each do |start, stop|
          redacted.bytesplice(redacted.bytesize, 0, json, from, start - from) << '""'
          from = stop
        end
        redacted.bytesplice(redacted.bytesize, 0, json, from, json.bytesize - from)
        redacted.force_encoding(Encoding::UTF_8)
      end
      private_class_method :redact
    end
  end
end
