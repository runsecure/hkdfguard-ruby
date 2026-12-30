# frozen_string_literal: true

module HkdfGuard
  module DataEncryptionKey
    # Runs code the application supplies - its tracer, its logger, its callbacks - so that an error
    # from it can never stop a rotation or decide what happens to a key.
    module Quiet
      module_function

      def run
        yield
      rescue StandardError
        nil
      end

      # Yields a span from component's tracer, or nil when starting one fails, and finishes it after.
      def span(component, name)
        span = run { component.tracer.start_span(name) }
        begin
          yield span
        ensure
          run { span&.finish }
        end
      end

      def record(span, error)
        run { Diagnostics::ComponentTelemetry.record_exception(span, error) }
      end
    end
  end
end
