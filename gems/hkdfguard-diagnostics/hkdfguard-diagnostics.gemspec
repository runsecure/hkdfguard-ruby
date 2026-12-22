# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's telemetry: span, attribute, event and metric names, and log messages.",
    description: "The OpenTelemetry names and log events every HkdfGuard gem emits, identical to the .NET " \
                 "and other ports' so one dashboard reads them all."
  )
  spec.add_dependency "logger", ">= 1.6", "< 2"
  spec.add_dependency "opentelemetry-api", "~> 1.4"
end
