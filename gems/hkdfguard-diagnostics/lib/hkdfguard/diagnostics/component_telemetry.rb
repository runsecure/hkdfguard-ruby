# frozen_string_literal: true

require "opentelemetry"

module HkdfGuard
  module Diagnostics
    # One component's telemetry: a tracer and a meter under one scope name, and the flag that turns
    # on sensitive-operation events. A component made with a shared_flag_owner reads and writes that
    # owner's flag instead of its own.
    #
    # The tracer and meter are looked up on every use, never cached, so an OpenTelemetry SDK
    # configured after this gem is loaded is still picked up.
    class ComponentTelemetry
      attr_reader :source_name

      def initialize(source_name, shared_flag_owner = nil)
        @source_name = source_name.dup.freeze
        @shared_flag_owner = shared_flag_owner
        @enable_sensitive_logging = false
      end

      # Whether operations add a hkdfguard.sensitive_operation event carrying metadata - names,
      # lengths, versions; never key, plaintext or ciphertext bytes. Off by default.
      def enable_sensitive_logging
        @shared_flag_owner ? @shared_flag_owner.enable_sensitive_logging : @enable_sensitive_logging
      end

      def enable_sensitive_logging=(value)
        if @shared_flag_owner
          @shared_flag_owner.enable_sensitive_logging = value
        else
          @enable_sensitive_logging = value ? true : false
        end
      end

      def tracer
        OpenTelemetry.tracer_provider.tracer(source_name)
      end

      # The component's meter, or nil when no OpenTelemetry metrics API is loaded
      # (opentelemetry-metrics-api is optional).
      def meter
        return nil unless OpenTelemetry.respond_to?(:meter_provider)

        OpenTelemetry.meter_provider.meter(source_name)
      end

      # Runs the block inside a span named name, made current for its duration. An exception from the
      # block is recorded on the span (ComponentTelemetry.record_exception) and re-raised.
      def in_span(name)
        span = tracer.start_span(name)
        OpenTelemetry::Trace.with_span(span) do
          yield span
        rescue Exception => e # rubocop:disable Lint/RescueException -- recorded, then re-raised unchanged
          ComponentTelemetry.record_exception(span, e)
          raise
        end
      ensure
        span&.finish
      end

      # Records exception on span and marks it failed with the exception's message. Nil-safe.
      def self.record_exception(span, exception)
        return if span.nil?

        span.record_exception(exception)
        span.status = OpenTelemetry::Trace::Status.error(exception.message)
      end

      # Adds a hkdfguard.sensitive_operation event to span, tagged with operation_name and details,
      # when the flag is on. Pass metadata only. Details that cost something to work out (a
      # plaintext's length, say) go in the block, which runs only when the event is added and
      # returns more of them.
      def log_sensitive_operation(span, operation_name, details = {})
        return if span.nil? || !enable_sensitive_logging

        attributes = { AttributeNames::OPERATION_NAME => operation_name }
        details.each { |key, value| attributes[key] = value }
        yield.each { |key, value| attributes[key] = value } if block_given?
        span.add_event(EventNames::SENSITIVE_OPERATION, attributes: attributes)
      end
    end
  end
end
