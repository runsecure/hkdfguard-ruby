# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # Builds a ConfigurationItemResolver from a token, a reader and one or more value providers
      # (.NET ConfigurationResolverBuilder, with the AddProtectedCache extension as a method of its
      # own). The token defaults to DefaultToken. A reader and at least one provider are required.
      # The reader isn't made for you, because only you can read your trusted template's keys into
      # it; make it with the same token. Each #build returns a new resolver sharing the reader and
      # providers:
      #
      #   token = DefaultToken.new
      #   reader = ConfigurationItemReader.new(token)
      #   reader.read_keys(template)
      #   resolver = ConfigurationResolverBuilder.new.with_token(token).with_reader(reader)
      #                                              .add_protected_cache(secrets).build
      class ConfigurationResolverBuilder
        def initialize
          @value_providers = []
          @token = DefaultToken.new
          @reader = nil
          @ignore_unresolvable_placeholders = false
          @max_resolution_depth = 1
        end

        # The token defining an item's sequences; use the reader's.
        def with_token(token)
          raise ArgumentError, "A token is required." unless token.is_a?(ConfigurationItemTokenBase)

          @token = token
          self
        end

        # The reader whose keys are the only keys the resolver may resolve.
        def with_reader(reader)
          raise ArgumentError, "A reader is required." unless reader.respond_to?(:keys)

          @reader = reader
          self
        end

        # Adds a value provider after any added already; earlier ones have priority.
        def add_value_provider(value_provider)
          raise ArgumentError, "A value provider is required." if value_provider.nil?

          @value_providers << value_provider
          self
        end

        # Adds a ProtectedCacheValueProvider over cache, after any provider added already.
        def add_protected_cache(cache) = add_value_provider(ProtectedCacheValueProvider.new(cache))

        # Whether an allowed key no provider has is copied unchanged rather than raising.
        def ignore_unresolvable_placeholders(ignore: true)
          @ignore_unresolvable_placeholders = ignore
          self
        end

        # The levels of items resolved; 1 inserts values as they are. Raises ArgumentError below 1.
        def with_max_resolution_depth(max_resolution_depth)
          unless max_resolution_depth.is_a?(Integer) && max_resolution_depth >= 1
            raise ArgumentError, "max_resolution_depth must be at least 1, not #{max_resolution_depth}."
          end

          @max_resolution_depth = max_resolution_depth
          self
        end

        # A new resolver. Raises InvalidOperationError without a reader or a value provider.
        def build
          raise InvalidOperationError, "A reader is required. Call with_reader before build." if @reader.nil?
          if @value_providers.empty?
            raise InvalidOperationError,
                  "At least one value provider is required. Call add_value_provider before build."
          end

          ConfigurationItemResolver.new(@token, @reader, *@value_providers,
                                        ignore_unresolvable_placeholders: @ignore_unresolvable_placeholders,
                                        max_resolution_depth: @max_resolution_depth)
        end
      end
    end
  end
end
