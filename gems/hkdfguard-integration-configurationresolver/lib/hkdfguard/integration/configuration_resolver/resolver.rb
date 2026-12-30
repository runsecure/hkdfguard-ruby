# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # Resolves text by replacing the configuration items a token delimits with values from one or
      # more ValueProviders, for only the keys a reader read (.NET ConfigurationItemResolver).
      #
      # Keys are trimmed as ConfigurationItemReader trims them. Only keys the reader's #keys returns
      # are looked up, so read the keys from a trusted template first; any other key raises without
      # a provider being asked for it. With several providers, each key is looked up in the order
      # given and the first that has it supplies the value, as with CompositeValueProvider. A key
      # that isn't allowed raises ConfigurationKeyError, whose message doesn't hold the key. A key no
      # provider has raises the same way, unless ignore_unresolvable_placeholders is set.
      #
      # The reader's keys are read on each resolve, so its most recent read applies. Empty items such
      # as ${} and a start sequence with no matching end sequence are copied unchanged, and a start
      # sequence preceded by the token's escape sequence is copied without the escape. By default
      # values are inserted as they are; set max_resolution_depth to resolve the items in values too.
      #
      # Values are written by their provider straight into the destination, a SecretBuffer, and are
      # never read as Strings. If resolving fails, the whole destination is wiped, so no partly
      # resolved value is left behind.
      class ConfigurationItemResolver
        # What a Resolution needs of its resolver.
        Settings = Struct.new(:provider, :start, :stop, :escape, :ignore_unresolvable, :max_depth)
        private_constant :Settings

        attr_reader :max_resolution_depth

        # token: the start, end and escape sequences of an item. reader: whose keys are the only
        # keys that may be resolved. value_providers: each key's provider, highest priority first.
        # ignore_unresolvable_placeholders: copy an allowed key no provider has unchanged, start and
        # end sequences included, rather than raising NOT_FOUND; a key that isn't allowed still raises
        # NOT_ALLOWED, and a provider's error still propagates. max_resolution_depth: the levels of
        # items resolved. At 1, the default, values are inserted exactly as they are; at 2 the items
        # in each value are resolved too, and so on. Items in values follow the source's rules: their
        # keys must be allowed, and escapes are applied, except at the last level, where a value is
        # inserted unchanged. A key whose value leads back to itself raises CYCLE, and an error in a
        # value reports the position of the source's item that led to it. Raises ArgumentError for a
        # missing token, reader or provider, or a depth below 1.
        def initialize(token, reader, *value_providers, ignore_unresolvable_placeholders: false,
                       max_resolution_depth: 1)
          raise ArgumentError, "A token is required." unless token.is_a?(ConfigurationItemTokenBase)
          raise ArgumentError, "A reader is required." unless reader.respond_to?(:keys)
          unless max_resolution_depth.is_a?(Integer) && max_resolution_depth >= 1
            raise ArgumentError, "max_resolution_depth must be at least 1, not #{max_resolution_depth}."
          end

          composite = CompositeValueProvider.new(*value_providers)
          @reader = reader
          @ignore_unresolvable_placeholders = ignore_unresolvable_placeholders ? true : false
          @max_resolution_depth = max_resolution_depth
          @settings = Settings.new(composite.providers.size == 1 ? composite.providers.first : composite,
                                   token.start_sequence.b.freeze, token.end_sequence.b.freeze,
                                   token.escape_sequence.to_s.b.freeze, @ignore_unresolvable_placeholders,
                                   max_resolution_depth).freeze
        end

        def ignore_unresolvable_placeholders? = @ignore_unresolvable_placeholders

        # Copies source - a String, or UTF-8 bytes (a binary String or a SecretBuffer) - into
        # destination (a SecretBuffer) as UTF-8, from its start, replacing each item with its UTF-8
        # value. Returns the bytes written; the rest of destination is left as it was. Raises
        # DestinationTooSmallError when the resolved text doesn't fit, and ConfigurationKeyError when
        # an item's key isn't allowed, has no value, or its value kept changing; destination is wiped.
        def resolve(source, destination)
          unless destination.is_a?(SecretBuffer)
            raise ArgumentError,
                  "The destination must be a HkdfGuard::SecretBuffer."
          end

          text, owned = Text.utf8_of(source)
          run = Resolution.new(@settings, destination, @reader.keys.to_set)
          begin
            run.write(text, 1, nil)
            run.written
          rescue Exception # rubocop:disable Lint/RescueException
            destination.wipe
            raise
          ensure
            ArrayUtility.zero_memory(text) if owned
          end
        end

        # One resolve call's state: the destination, how much of it is written, the allowed keys, and
        # the keys whose values are being resolved, outermost first.
        class Resolution
          attr_reader :written

          def initialize(settings, destination, allowed_keys)
            @settings = settings
            @destination = destination
            @allowed_keys = allowed_keys
            @resolving = []
            @written = 0
            @start = settings.start
            @end = settings.stop
            @escape = settings.escape
          end

          # Copies text (binary) to the destination, replacing each item with its value. depth is 1
          # for the source, 2 for a value in it, and so on; item_index is the index of the source's
          # item that led to this text, or nil for the source itself.
          def write(text, depth, item_index)
            position = 0
            loop do
              start_index = text.byteindex(@start, position)
              return copy(text, position, text.bytesize - position) if start_index.nil?

              key_start = start_index + @start.bytesize
              if escaped?(text, position, start_index)
                copy(text, position, start_index - @escape.bytesize - position)
                copy(@start, 0, @start.bytesize)
                consumed = key_start
              else
                end_index = text.byteindex(@end, key_start)
                return copy(text, position, text.bytesize - position) if end_index.nil?

                consumed = end_index + @end.bytesize
                write_item(text, position, start_index, key_start, end_index, consumed, depth, item_index)
              end
              position = consumed
            end
          end

          private

          def escaped?(text, position, start_index)
            !@escape.empty? && start_index - @escape.bytesize >= position &&
              Text.at?(text, start_index - @escape.bytesize, @escape)
          end

          def write_item(text, position, start_index, key_start, end_index, consumed, depth, item_index)
            key = Text.item_key(text, key_start, end_index)
            return copy(text, position, consumed - position) if key.empty?

            copy(text, position, start_index - position)
            source_index = item_index || start_index
            copy(text, start_index, consumed - start_index) unless write_value(key, source_index, depth)
          end

          # Writes key's value, resolving the items in it when the depth allows. False when no
          # provider has the key and unresolvable placeholders are ignored: the item is copied as is.
          def write_value(key, source_index, depth)
            unless @allowed_keys.include?(key)
              raise ConfigurationKeyError.new(key, ConfigurationKeyErrorCode::NOT_ALLOWED,
                                              source_index)
            end
            if @resolving.include?(key)
              raise ConfigurationKeyError.new(key, ConfigurationKeyErrorCode::CYCLE,
                                              source_index)
            end

            status, length = provide(key, source_index)
            return false if status == ValueStatus::NOT_FOUND && @settings.ignore_unresolvable
            raise DestinationTooSmallError if status == ValueStatus::DESTINATION_TOO_SMALL
            unless status == ValueStatus::FOUND
              raise ConfigurationKeyError.new(key, ConfigurationKeyErrorCode::NOT_FOUND, source_index)
            end

            room = @destination.bytesize - @written
            unless length.is_a?(Integer) && length.between?(0, room)
              raise InvalidOperationError, "A value provider reported writing #{length.inspect} bytes into #{room}."
            end

            resolve_value(key, length, source_index, depth)
            true
          end

          def provide(key, source_index)
            @settings.provider.try_get_bytes(key, @destination, @written)
          rescue ConfigurationKeyError => e
            raise unless e.source_index.nil?

            raise ConfigurationKeyError.new(e.key, e.error, source_index)
          end

          # Keeps the value just written, or - below the last level, when it holds a start sequence -
          # moves it to a copy, wipes it in the destination, and writes it back resolved.
          def resolve_value(key, length, source_index, depth)
            return @written += length if depth >= @settings.max_depth

            copy = @destination.read(@written, length)
            return @written += length if copy.byteindex(@start).nil?

            @destination.write("\0" * length, @written)
            @resolving.push(key)
            write(copy, depth + 1, source_index)
            @resolving.pop
          ensure
            ArrayUtility.zero_memory(copy) if copy
          end

          # Copies length bytes of text from offset straight into the destination: no substring, which
          # when it runs to text's end shares text's buffer and outlives the wipe of text.
          def copy(text, offset, length)
            raise DestinationTooSmallError if length > @destination.bytesize - @written
            return if length.zero?

            @destination.write(text, @written, from: offset, length: length)
            @written += length
          end
        end
        private_constant :Resolution
      end
    end
  end
end
