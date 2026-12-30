# frozen_string_literal: true

require "json"

module HkdfGuardTest
  # What a real-store integration test expects a secret to hold: the JSON object in an environment
  # variable.
  module ExpectedSecret
    module_function

    # The object in variable, or nil when it isn't set.
    def read(variable)
      text = ENV.fetch(variable, "")
      text.empty? ? nil : JSON.parse(text)
    end

    # Each scalar member as the cache gives it under "name#key": a string as it is, anything else as
    # its JSON text.
    def members(expected)
      expected.reject { |_, value| value.is_a?(Hash) || value.is_a?(Array) }
              .transform_values { |value| value.is_a?(String) ? value : JSON.generate(value) }
    end

    # Asserts value (a secret's whole value) is the JSON of expected; member order and spacing aside.
    def assert_whole_value(test, expected, value)
      test.assert_equal expected, JSON.parse(value), "The secret's whole value isn't the expected JSON."
    end
  end
end
