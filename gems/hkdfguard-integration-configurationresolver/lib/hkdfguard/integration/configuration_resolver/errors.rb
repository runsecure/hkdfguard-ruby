# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # Why a configuration item could not be resolved (.NET ConfigurationKeyError). Each is its
      # .NET name, which is what messages show.
      module ConfigurationKeyErrorCode
        # The key was not read by the configuration item reader, so no value provider was asked for it.
        NOT_ALLOWED = "NotAllowed"
        # The key was allowed, but no value provider has a value for it.
        NOT_FOUND = "NotFound"
        # The value kept changing size while it was read, such as a secret being replaced.
        VALUE_UNSTABLE = "ValueUnstable"
        # The key's value, resolved through the items in it, leads back to the same key.
        CYCLE = "Cycle"
      end

      # The value for a configuration key could not be resolved (.NET ConfigurationKeyException).
      # The message holds only the item's position and the error, so it is safe to log. #key may come
      # from the source text, which may be untrusted: treat it as untrusted before logging it.
      class ConfigurationKeyError < StandardError
        # key: the item's trimmed key. error: a ConfigurationKeyErrorCode. source_index: the byte
        # index in the UTF-8 source where the item's start sequence begins, or nil when it isn't
        # known, as when a value provider raises it.
        attr_reader :key, :error, :source_index

        def initialize(key, error, source_index = nil)
          super(if source_index.nil?
                  "The value for a configuration key could not be resolved (#{error})."
                else
                  "The configuration item at index #{source_index} could not be resolved (#{error})."
                end)
          @key = key
          @error = error
          @source_index = source_index
        end
      end

      # The destination is too small for the resolved text (the ArgumentException a .NET resolver
      # throws for its destination).
      class DestinationTooSmallError < ArgumentError
        def initialize(message = "The destination is too small for the resolved text.") = super
      end
    end
  end
end
