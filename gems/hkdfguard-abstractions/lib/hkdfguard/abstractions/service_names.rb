# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # The rule for a service name, the identity of a KEK in the native library: 1 to 128 characters,
    # each an ASCII letter, digit or '.', not starting with '.' and never containing "..". Enforced
    # before any native call, so a bad name fails with a clear message.
    module ServiceNames
      MAX_LENGTH = 128

      module_function

      def valid?(name) = problem(name).nil?

      # Why name isn't a valid service name, or nil if it is. Lengths and positions count UTF-16 code
      # units, as the .NET port's messages do.
      def problem(name)
        return "A service name is required." if name.nil? || name.empty?

        length = Text.utf16_length(name)
        return "A service name is at most #{MAX_LENGTH} characters; this one is #{length}." if length > MAX_LENGTH
        return "A service name can't start with '.'." if name.start_with?(".")

        # Every character before the first invalid one is ASCII, so its index is its UTF-16 position.
        previous = nil
        name.each_char.with_index do |char, position|
          if char == "."
            return "A service name can't contain '..'." if previous == "."
          elsif !char.match?(/\A[A-Za-z0-9]\z/)
            return "A service name may contain only ASCII letters, digits and '.'; " \
                   "it has U+#{format('%04X', utf16_unit(char))} at position #{position}."
          end
          previous = char
        end
        nil
      end

      # Raises ArgumentError if name isn't a valid service name.
      def validate!(name, param_name = "service_name")
        raise ArgumentError, "#{param_name} is required." if name.nil?

        problem = problem(name)
        raise ArgumentError, problem if problem

        name
      end

      def utf16_unit(char)
        codepoint = char.ord
        codepoint > 0xFFFF ? 0xD800 + ((codepoint - 0x10000) >> 10) : codepoint
      end
      private_class_method :utf16_unit
    end
  end
end
