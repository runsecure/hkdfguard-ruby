# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's shared types: the value form, purposes, service names, errors and interfaces.",
    description: "The rules every HkdfGuard gem shares - the enc::v<n>:: value form, the configuration purpose " \
                 "AAD, service names, the error hierarchy, secret buffers - and the duck-typed interfaces " \
                 "between them."
  )
  spec.add_dependency "fiddle", ">= 1.1", "< 2"
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
end
