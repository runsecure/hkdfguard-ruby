# frozen_string_literal: true

require "opentelemetry"

module HkdfGuardTest
  # A tracer provider that records every span, so tests can see names, attributes, events and
  # exceptions without an OpenTelemetry SDK.
  class RecordingTracerProvider
    Span = Struct.new(:name, :scope, :attributes, :events, :exceptions, :status, :finished, :parent) do
      def set_attribute(key, value)
        attributes[key] = value
        self
      end

      def add_event(name, attributes: {})
        events << [name, attributes]
        self
      end

      def record_exception(exception, attributes: nil) # rubocop:disable Lint/UnusedMethodArgument
        exceptions << exception
      end

      def finish(end_timestamp: nil) # rubocop:disable Lint/UnusedMethodArgument
        self.finished = true
        self
      end

      def recording? = true
      def context = OpenTelemetry::Trace::SpanContext.new
      def event_names = events.map(&:first)
    end

    class Tracer
      def initialize(provider, scope)
        @provider = provider
        @scope = scope
      end

      def start_span(name, **)
        raise @provider.raise_on_start if @provider.raise_on_start

        parent = OpenTelemetry::Trace.current_span
        span = Span.new(name, @scope, {}, [], [], nil, false, parent.is_a?(Span) ? parent : nil)
        @provider.spans << span
        span
      end
    end

    attr_reader :spans
    attr_accessor :raise_on_start

    def initialize
      @spans = []
      @raise_on_start = nil
    end

    def tracer(name = nil, _version = nil)
      Tracer.new(self, name)
    end

    def named(name) = spans.select { |span| span.name == name }

    # Installs a recorder for the block, and puts back what was there. Shadows the reader rather
    # than assigning: the API's proxy provider accepts one delegate per process.
    def self.record
      provider = new
      OpenTelemetry.define_singleton_method(:tracer_provider) { provider }
      yield provider
    ensure
      OpenTelemetry.singleton_class.remove_method(:tracer_provider)
    end
  end

  # A meter provider recording counter additions, installed as OpenTelemetry.meter_provider.
  class RecordingMeterProvider
    Counter = Struct.new(:name, :unit, :description, :adds) do
      def add(value, attributes: {}) = adds << [value, attributes]
    end

    class Meter
      def initialize(provider) = @provider = provider

      def create_counter(name, unit:, description:)
        @provider.counters[name] ||= Counter.new(name, unit, description, [])
      end
    end

    attr_reader :counters, :scopes

    def initialize
      @counters = {}
      @scopes = []
    end

    def meter(name)
      @scopes << name
      Meter.new(self)
    end

    def self.record
      provider = new
      OpenTelemetry.define_singleton_method(:meter_provider) { provider }
      yield provider
    ensure
      OpenTelemetry.singleton_class.remove_method(:meter_provider)
    end
  end

  # Collects Logger#add calls.
  class RecordingLogger
    Entry = Struct.new(:severity, :message, :progname)
    attr_reader :entries

    def initialize = @entries = []

    def add(severity, message = nil, progname = nil)
      @entries << Entry.new(severity, message, progname)
      true
    end

    def event_ids = entries.map { |entry| entry.message.event_id }
  end

  # Turns a component's sensitive logging on for the block.
  def self.with_sensitive_logging(component)
    previous = component.enable_sensitive_logging
    component.enable_sensitive_logging = true
    yield
  ensure
    component.enable_sensitive_logging = previous
  end
end

module HkdfGuardTest
  # L12 (second review): with sensitive logging off, nothing a failed operation logs or records on a
  # span - message, status, or an exception's whole cause chain - names the secret.
  module NameWithheld
    def assert_name_withheld(name, logger, tracer)
      refute_empty tracer.spans, "a span was recorded"
      texts = Array(logger&.entries).flat_map do |entry|
        [entry.message.to_s, entry.message.exception&.full_message.to_s]
      end
      tracer.spans.each do |span|
        texts << span.status&.description.to_s
        texts.concat(span.exceptions.map { |exception| exception.full_message(highlight: false) })
      end

      refute_empty logger.entries, "something was logged" if logger

      texts.each { |text| refute_match(/#{Regexp.escape(name)}/i, text) }
    end
  end
end
