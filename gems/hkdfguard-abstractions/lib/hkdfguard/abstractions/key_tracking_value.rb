# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # An encrypted value with the key version it was encrypted under: what a format provider formats
    # into, and parses out of, a stored string. value is the value form as ASCII bytes, not decoded.
    # Compared by identity, as the .NET class is, so a cache's compare-and-swap sees a replacement.
    class KeyTrackingValue
      attr_reader :key_version, :value

      def initialize(key_version:, value:)
        @key_version = key_version
        @value = value.frozen? ? value : value.dup.freeze
        freeze
      end

      def inspect = "#<#{self.class.name} v#{key_version} #{value.bytesize} bytes>"
    end
  end
end
