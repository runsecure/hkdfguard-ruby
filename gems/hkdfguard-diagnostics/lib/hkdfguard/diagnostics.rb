# frozen_string_literal: true

require_relative "diagnostics/names"
require_relative "diagnostics/component_telemetry"
require_relative "diagnostics/telemetry"
require_relative "diagnostics/cache_metrics"
require_relative "diagnostics/log_text"
require_relative "diagnostics/log"

module HkdfGuard
  # Every gem's telemetry, centralized: the names (identical in every HkdfGuard port), one
  # ComponentTelemetry per component, the cache operations counter, and the log events.
  module Diagnostics
  end
end
