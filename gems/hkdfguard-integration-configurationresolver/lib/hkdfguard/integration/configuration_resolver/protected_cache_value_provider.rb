# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # A value provider over a ProtectedReadOnlyCache, so the items in a template -
      # "Password=${db-password}" - resolve from HkdfGuard's protected caches: a ProtectedCache, a
      # ProtectedCacheCollection, a FilePerSecretCache, or a remote secret store's cache (AWS Secrets
      # Manager, Azure Key Vault, Google Secret Manager, HashiCorp Vault). A template's key is the
      # cache's name as it is, so a remote cache's "app-config#api-key" form works unchanged.
      #
      # Each value is decrypted into a SecretBuffer, copied into the resolver's destination and
      # wiped; it is never a String. try_get_value, the one member that returns one, raises unless
      # allow_string_values is set. The resolver itself never calls it.
      #
      # A remote cache fetches a value it hasn't cached yet while resolving. Call #prefetch with the
      # template's reader first: the cache keeps what it fetches, so resolve then reads only from
      # memory.
      class ProtectedCacheValueProvider < ValueProviderBase
        attr_reader :cache

        # cache: the cache values are read from. allow_string_values: whether try_get_value may
        # return a value as a String; false by default, when it raises InvalidOperationError.
        def initialize(cache, allow_string_values: false)
          super()
          raise ArgumentError, "A cache is required." unless cache.respond_to?(:decrypt_bytes)

          @cache = cache
          @allow_string_values = allow_string_values ? true : false
        end

        def allow_string_values? = @allow_string_values

        # Fetches each key - every key a reader has read, or each of keys - once, so a later resolve
        # doesn't fetch. A key the cache doesn't have is skipped; resolve reports it.
        def prefetch(keys)
          raise ArgumentError, "keys must be a reader or several keys, not one String." if keys.is_a?(String)

          names = keys.is_a?(KeyReader) ? keys.keys : keys
          raise ArgumentError, "keys must be a reader or several keys." unless names.respond_to?(:each)

          names.uniq.each { |key| @cache.max_decrypted_length(key) }
          nil
        end

        def try_get_bytes(key, destination, offset)
          raise ArgumentError, "A key is required." if key.nil?

          return [ValueStatus::NOT_FOUND, 0] if @cache.max_decrypted_length(key).nil?

          value = @cache.decrypt_bytes(key)
          return [ValueStatus::NOT_FOUND, 0] if value.nil? || value.bytesize.zero?
          return [ValueStatus::DESTINATION_TOO_SMALL, 0] if value.bytesize > destination.bytesize - offset

          value.with_bytes { |bytes| destination.write(bytes, offset) }
          [ValueStatus::FOUND, value.bytesize]
        ensure
          value&.close
        end

        # Raises InvalidOperationError unless allow_string_values is set.
        def try_get_value(key)
          unless @allow_string_values
            raise InvalidOperationError,
                  "ProtectedCacheValueProvider doesn't return values as strings unless allow_string_values is set."
          end

          super
        end

        protected

        def find_byte_count(key) = @cache.max_decrypted_length(key)
      end
    end
  end
end
