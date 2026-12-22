# frozen_string_literal: true

module HkdfGuard
  module EncryptedConfiguration
    # A nested configuration document - a Hash parsed from JSON or YAML - as .NET's configuration
    # sees it: every leaf under its full path, sections joined by ":" ("ConnectionStrings:Orders"),
    # array elements by index ("Hosts:0"), each value a String. Keys are looked up ignoring case, as
    # .NET's configuration does, so a value a pipeline protected under "ConnectionStrings:Orders" is
    # found under any spelling of that path. A pipeline binds each value to its full path, which is
    # why ProtectedConfiguration reads the same paths.
    class FlatConfiguration
      SEPARATOR = ":"

      # document: a Hash (string or symbol keys) of Hashes, Arrays and scalars. A nil leaf has no
      # value; any other scalar becomes its #to_s.
      def initialize(document)
        raise ArgumentError, "A configuration document must be a Hash." unless document.is_a?(Hash)

        @values = {}
        @keys = {}
        flatten(document, nil)
        @values.freeze
        @keys.freeze
        freeze
      end

      # The value at key, any case, or nil.
      def [](key) = key.nil? ? nil : @values[fold(key.to_s)]

      def key?(key) = !key.nil? && @values.key?(fold(key.to_s))

      # The paths of every value, as the document spells them.
      def keys = @keys.values

      # [path, value] pairs, as the document spells the paths.
      def to_h = @keys.to_h { |folded, key| [key, @values[folded]] }

      def each(&) = to_h.each(&)

      private

      def fold(key) = key.upcase

      def flatten(node, path)
        case node
        when Hash then node.each { |name, child| flatten(child, join(path, name.to_s)) }
        when Array then node.each_with_index { |child, index| flatten(child, join(path, index.to_s)) }
        else store(path, node)
        end
      end

      def join(path, name) = path.nil? ? name : "#{path}#{SEPARATOR}#{name}"

      def store(path, value)
        folded = fold(path)
        if @keys.key?(folded)
          raise ArgumentError,
                "The configuration document holds '#{path}' more than once, ignoring case."
        end

        @keys[folded] = path.dup.freeze
        @values[folded] = value.nil? ? nil : value.to_s.dup.freeze
      end
    end
  end
end
