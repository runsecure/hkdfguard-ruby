# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # The start, end and escape sequences of a configuration item delimited like ${Name}. Use the
      # same token for a reader and the resolver given that reader. Immutable.
      class ConfigurationItemTokenBase
        DEFAULT_START_SEQUENCE = "${"
        DEFAULT_END_SEQUENCE = "}"
        # DefaultToken's escape sequence: $${Name} is written as the literal text ${Name}.
        DEFAULT_ESCAPE_SEQUENCE = "$"

        # start_sequence and end_sequence: mark an item's start and end. escape_sequence: directly
        # before a start sequence, makes it literal text instead of an item's start; nil for none.
        # The escape sequence is removed and the start sequence copied as text; only the start
        # sequence is escaped, so the text after it can hold other items. An escape sequence anywhere
        # else is ordinary text. Raises ArgumentError for an empty or missing sequence.
        attr_reader :start_sequence, :end_sequence, :escape_sequence

        def initialize(start_sequence: DEFAULT_START_SEQUENCE, end_sequence: DEFAULT_END_SEQUENCE,
                       escape_sequence: nil)
          { "start_sequence" => start_sequence, "end_sequence" => end_sequence }.each do |name, value|
            raise ArgumentError, "#{name} must be a non-empty String." unless value.is_a?(String) && !value.empty?
          end
          unless escape_sequence.nil? || (escape_sequence.is_a?(String) && !escape_sequence.empty?)
            raise ArgumentError, "escape_sequence must not be empty; pass nil for no escape sequence."
          end

          @start_sequence = start_sequence.dup.freeze
          @end_sequence = end_sequence.dup.freeze
          @escape_sequence = escape_sequence&.dup&.freeze
          freeze
        end
      end

      # ${ and }, with $ as its escape sequence, so $${Name} is written as the literal text ${Name}.
      class DefaultToken < ConfigurationItemTokenBase
        def initialize = super(escape_sequence: DEFAULT_ESCAPE_SEQUENCE)
      end
    end
  end
end
