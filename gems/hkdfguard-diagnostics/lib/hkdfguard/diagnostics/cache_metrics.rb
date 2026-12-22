# frozen_string_literal: true

module HkdfGuard
  module Diagnostics
    # The protected caches' one counter, hkdfguard.cache.operations, tagged by operation and result.
    module CacheMetrics
      UNIT = "{operation}"
      DESCRIPTION = "Number of ProtectedCache operations, tagged by operation and result."

      # Adds one operation. Does nothing when no metrics API is loaded.
      def self.record(operation, result)
        counter = operations
        counter&.add(1, attributes: { AttributeNames::OPERATION_NAME => operation, AttributeNames::RESULT => result })
      end

      # The counter, or nil without a metrics API.
      def self.operations
        meter = Telemetry::CACHE.meter
        meter&.create_counter(MetricNames::Cache::OPERATIONS, unit: UNIT, description: DESCRIPTION)
      end
    end
  end
end
