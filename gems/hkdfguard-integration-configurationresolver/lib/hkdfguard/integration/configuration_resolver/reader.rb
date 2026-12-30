# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # What a resolver needs of a reader: the keys it may resolve (.NET IConfigurationItemReader's
      # Keys). ConfigurationItemReader implements it.
      module KeyReader
        # The keys of the most recent read.
        def keys = raise(NotImplementedError, "#{self.class} must define keys")
      end

      # Reads text and extracts the keys of the configuration items a token's start and end
      # sequences delimit (.NET ConfigurationItemReader). Keys are trimmed of surrounding whitespace,
      # and empty keys are skipped. A start sequence with no matching end sequence is ignored, and so
      # is one preceded by the token's escape sequence. Each read replaces the keys #keys returns.
      class ConfigurationItemReader
        include KeyReader

        def initialize(token)
          raise ArgumentError, "A token is required." unless token.is_a?(ConfigurationItemTokenBase)

          @start = token.start_sequence.b.freeze
          @end = token.end_sequence.b.freeze
          @escape = token.escape_sequence.to_s.b.freeze
          @keys = [].freeze
        end

        # The keys extracted by the most recent read; none before the first.
        def keys = @keys.dup

        # Extracts the keys of the items in text: a String, or UTF-8 bytes (a binary String or a
        # SecretBuffer). Returns the trimmed keys in the order they appear.
        def read_keys(text)
          keys = []
          add_keys(text, keys)
          @keys = keys.freeze
          keys.dup
        end

        # Reads io to its end as text, from its current position, and extracts the keys of its
        # items; io is left open. encoding: io's, UTF-8 by default; a UTF-8, UTF-16 or UTF-32 byte
        # order mark in io takes precedence.
        def read_keys_from(io, encoding: nil)
          raise ArgumentError, "An IO is required." unless io.respond_to?(:read)

          read_keys(Text.decode_stream_text(io.read.to_s, encoding))
        end

        # Extracts the keys of the items in each of several texts, such as a configuration's values,
        # keeping the keys of all of them. Each is read on its own, so an item can't start in one
        # text and end in the next. Raises ArgumentError for a single String or a nil text.
        def read_keys_all(texts)
          if texts.is_a?(String)
            raise ArgumentError,
                  "texts must be several texts, not one String: use read_keys for one."
          end
          raise ArgumentError, "texts must be Enumerable." unless texts.respond_to?(:each)

          keys = []
          texts.each do |text|
            raise ArgumentError, "The texts must not contain nil." if text.nil?

            add_keys(text, keys)
          end
          @keys = keys.freeze
          keys.dup
        end

        private

        def add_keys(text, keys)
          data, owned = Text.utf8_of(text)
          position = 0
          loop do
            start_index = data.byteindex(@start, position) or break
            escaped = !@escape.empty? && start_index - @escape.bytesize >= position &&
                      Text.at?(data, start_index - @escape.bytesize, @escape)
            position = start_index + @start.bytesize
            next if escaped

            end_index = data.byteindex(@end, position) or break
            key = Text.item_key(data, position, end_index)
            keys << key unless key.empty?
            position = end_index + @end.bytesize
          end
        ensure
          ArrayUtility.zero_memory(data) if owned
        end
      end
    end
  end
end
