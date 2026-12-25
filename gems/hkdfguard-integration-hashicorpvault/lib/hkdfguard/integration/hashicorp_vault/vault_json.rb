# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # How the client reads Vault's JSON. The tokens a response carries - auth.client_token after a
      # login, wrap_info.token for a wrapped response - are protected before the body is parsed: each is
      # unescaped straight from the body into a SecretBuffer, encrypted by the client's token protector,
      # and overwritten in the body with '*', so it never becomes a String. A token lookup's data.id,
      # which repeats the token the caller holds, is overwritten with '*' before parsing too, as is any
      # other response's data.id equal to a token the client holds.
      module VaultJson
        Scanner = Cache::JsonScanner
        TOKEN_MEMBERS = { "auth" => "client_token", "wrap_info" => "token" }.freeze
        ENVELOPE_MEMBERS = %w[data auth wrap_info].freeze
        private_constant :Scanner, :TOKEN_MEMBERS, :ENVELOPE_MEMBERS

        # What a body parsed to: its value, and whether it was Vault's envelope (an object with "data",
        # "auth" or "wrap_info", as vault-client-go decides).
        Parsed = Struct.new(:value, :envelope)

        module_function

        # auth/token/lookup and lookup-self, under any namespace prefix: the two that answer with the
        # token itself, as data.id. Judged by the URI the request was finally sent to, after any redirect,
        # unescaped as Vault unescapes it: a path sent as one escaped segment ("auth%2Ftoken") reaches the
        # same endpoint.
        def token_lookup?(uri)
          path = uri.path.b.gsub(/%\h\h/) { |escape| escape[1..].hex.chr }
          path.match?(%r{/auth/token/lookup(?:-self)?/*\z})
        end

        # Parses body (a binary String, wiped once read) into a Parsed, with auth.client_token and
        # wrap_info.token as StaticVaultTokens protected by token_protector; data.id is blanked when
        # redact_lookup, and otherwise when it equals a token held_tokens returns: called only when the
        # response has a data.id, for the client's protected tokens. what names the response in errors.
        # Raises InvalidDataError when body isn't JSON, or holds a token that isn't one.
        def parse(body, token_protector, what, redact_lookup: false, held_tokens: nil)
          scanner = Scanner.new(body)
          ids = []
          tokens, envelope = if scanner.peek_kind == :object then protect_tokens(scanner, body, token_protector, ids)
                             else [{}, false].tap { scanner.skip_value(0) }
                             end
          scanner.finish!
          redact_ids(scanner, body, ids, token_protector, redact_lookup ? nil : held_tokens || -> { [] })
          value = JSON.parse(body.force_encoding(Encoding::UTF_8))
          # On json 2.x a repeated member's last value wins, which may not be the object the token came from.
          tokens.each do |(member, name), token|
            raise InvalidDataError, "#{what} holds #{member} more than once." unless value[member].is_a?(Hash)

            value[member][name] = token
          end
          Parsed.new(value, envelope)
        rescue Scanner::SyntaxError, JSON::ParserError
          raise InvalidDataError, "#{what} isn't valid JSON.", cause: nil
        ensure
          # shared: JSON.parse leaves body sharing its buffer with a hidden copy, which an ordinary
          # wipe can't reach. body is the transport's own buffer, so nothing else shares it.
          ArrayUtility.zero_memory(body, shared: true)
        end

        # A string, or whatever JSON stands in a string's place as its text (.NET's lenient strings).
        def string(value)
          case value
          when nil, String then value
          when Hash, Array then JSON.generate(value)
          else value.to_s
          end
        end

        # An integer, read from a number or a numeric string; nil for null.
        def integer(value)
          case value
          when nil, Integer then value
          when Float then value.to_i
          when String then Integer(value, 10)
          else raise InvalidDataError, "Expected an integer, not #{value.class}."
          end
        rescue ArgumentError
          raise InvalidDataError, "'#{value}' isn't an integer.", cause: nil
        end

        # A number (Integer or Float), read from a number or a numeric string; nil for null.
        def number(value)
          case value
          when nil, Integer, Float then value
          when String then Float(value)
          else raise InvalidDataError, "Expected a number, not #{value.class}."
          end
        rescue ArgumentError
          raise InvalidDataError, "'#{value}' isn't a number.", cause: nil
        end

        # true or false; nil for null.
        def boolean(value)
          return value if [nil, true, false].include?(value)

          raise InvalidDataError, "Expected true or false, not #{value.class}."
        end

        # An RFC 3339 time, as Go writes it (up to nine fractional digits); nil for null or "".
        def time(value)
          return nil if value.nil? || value == ""
          raise InvalidDataError, "Expected a date-time string, not #{value.class}." unless value.is_a?(String)

          Time.iso8601(value)
        rescue ArgumentError
          raise InvalidDataError, "'#{value}' isn't a date-time.", cause: nil
        end

        # Walks the top-level object: records which members make it an envelope, protects the tokens,
        # and adds each data.id string's range to ids. Returns [tokens by [member, name], envelope].
        def protect_tokens(scanner, body, token_protector, ids)
          tokens = {}
          envelope = false
          scanner.each_member do |start, stop|
            member = scanner.name(start, stop)
            envelope ||= ENVELOPE_MEMBERS.include?(member)
            if TOKEN_MEMBERS.key?(member) && scanner.peek_kind == :object
              read_token(scanner, body, token_protector, member, tokens)
            elsif member == "data" && scanner.peek_kind == :object
              read_ids(scanner, ids)
            else
              scanner.skip_value(1)
            end
          end
          [tokens, envelope]
        end
        private_class_method :protect_tokens

        def read_token(scanner, body, token_protector, member, tokens)
          scanner.each_member(2) do |start, stop|
            unless scanner.name(start, stop) == TOKEN_MEMBERS[member] && scanner.peek_kind == :string
              scanner.skip_value(2)
              next
            end

            first, last = scanner.string_token
            tokens[[member, TOKEN_MEMBERS[member]]] = protect(scanner.copy_value(first, last), token_protector)
            blank(body, first, last)
          end
        end
        private_class_method :read_token

        def read_ids(scanner, ids)
          scanner.each_member(2) do |start, stop|
            next scanner.skip_value(2) unless scanner.name(start, stop) == "id" && scanner.peek_kind == :string

            ids << scanner.string_token
          end
        end
        private_class_method :read_ids

        # Blanks every id with no held_tokens; otherwise those equal to one of the protected tokens it returns.
        def redact_ids(scanner, body, ids, token_protector, held_tokens)
          return if ids.empty?
          return ids.each { |id| blank(body, *id) } if held_tokens.nil?

          held_tokens.call.each do |protected_token|
            token = VaultHttp.decrypt_token(token_protector, protected_token)
            begin
              ids.each { |id| blank(body, *id) if same?(scanner.copy_value(*id), token) }
            ensure
              token.close
            end
          rescue InvalidOperationError
            next # one that doesn't decrypt is no token this client could have sent
          end
        end
        private_class_method :redact_ids

        # Whether id (a SecretBuffer, closed here) holds token's bytes.
        def same?(id, token)
          id.with_bytes { |bytes| token.with_bytes { |expected| bytes == expected } }
        ensure
          id.close
        end
        private_class_method :same?

        # A token's bytes (a SecretBuffer, wiped), protected; nil for an empty one.
        def protect(token, token_protector)
          return nil if token.bytesize.zero?
          unless token.with_bytes { |bytes| VaultHttp.valid_token?(bytes) }
            raise InvalidDataError, "Vault returned a token that isn't one: printable ASCII, with no spaces."
          end

          StaticVaultToken.new(token_protector.encrypt(token))
        ensure
          token.close
        end
        private_class_method :protect

        # Overwrites the string token at [first, last) - between its quotes - with '*'.
        def blank(body, first, last)
          ((first + 1)...(last - 1)).each { |at| body.setbyte(at, 0x2A) }
        end
        private_class_method :blank
      end

      # A JSON object read into attributes: declared with field, built by from_json, written back by
      # to_h. Types: :string (lenient), :integer, :number, :boolean, :time, :token (a StaticVaultToken),
      # :any (the JSON value as it is), a Model class, [type] for an array, { type } for an object of
      # values, and a Proc returning any of those (so models can refer to each other whatever order they
      # load in). Members it doesn't declare are kept in extra.
      class VaultModel
        def self.fields = @fields ||= {}

        def self.inherited(subclass)
          super
          subclass.instance_variable_set(:@fields, fields.dup)
        end

        # Declares attribute name, read from the JSON member json_name, of type. A required attribute
        # must be given to new: a request body Vault needs it in.
        def self.field(name, type, json_name = name.to_s, required: false)
          fields[name] = [json_name, type, required]
          attr_accessor name
        end

        # The model in value, a JSON object (a Hash); nil for null. Raises InvalidDataError for anything
        # else, or a member of the wrong type.
        def self.from_json(value)
          return nil if value.nil?
          raise InvalidDataError, "Expected a JSON object for #{name}, not #{value.class}." unless value.is_a?(Hash)

          model = allocate
          model.send(:read, value)
          model
        end

        # Reads value as type.
        def self.convert(value, type)
          return nil if value.nil?

          case type
          when Array then list(value).map { |element| convert(element, type.first) }
          when Hash then object(value).transform_values { |element| convert(element, type.values.first) }
          when Class then type.from_json(value)
          when Proc then convert(value, type.call)
          when :token then token(value)
          when :any then value
          else VaultJson.public_send(type, value)
          end
        end

        def self.list(value)
          value.is_a?(Array) ? value : raise(InvalidDataError, "Expected a JSON array, not #{value.class}.")
        end

        def self.object(value)
          value.is_a?(Hash) ? value : raise(InvalidDataError, "Expected a JSON object, not #{value.class}.")
        end

        def self.token(value)
          return value if value.is_a?(StaticVaultToken)

          raise InvalidDataError, "A Vault token can only be read by a VaultClient, which protects it."
        end
        private_class_method :list, :object, :token

        def initialize(**attributes)
          @extra = {}
          attributes.each do |name, value|
            raise ArgumentError, "#{self.class.name} has no attribute '#{name}'." unless self.class.fields.key?(name)

            instance_variable_set(:"@#{name}", value)
          end
          self.class.fields.each do |name, (_, _, required)|
            raise ArgumentError, "#{self.class.name} requires #{name}." if required && attributes[name].nil?
          end
        end

        # Members the JSON held that the model doesn't declare.
        attr_reader :extra

        # The model as JSON-ready values: set attributes under their JSON names, then extra.
        def to_h
          values = {}
          self.class.fields.each do |name, (json_name, _)|
            value = public_send(name)
            values[json_name] = self.class.send(:dump, value) unless value.nil?
          end
          @extra.merge(values)
        end

        def to_json(*) = to_h.to_json(*)

        def ==(other) = other.class == self.class && other.to_h == to_h
        alias eql? ==
        def hash = [self.class, to_h].hash

        def self.dump(value)
          case value
          when VaultModel then value.to_h
          when Array then value.map { |element| dump(element) }
          when Hash then value.transform_values { |element| dump(element) }
          when Time then value.iso8601(9)
          else value
          end
        end
        private_class_method :dump

        private

        def read(json)
          @extra = {}
          known = {}
          self.class.fields.each do |name, (json_name, type)|
            known[json_name] = true
            instance_variable_set(:"@#{name}", self.class.convert(json[json_name], type))
          end
          json.each { |member, value| @extra[member] = value unless known[member] }
        end
      end
    end
  end
end
