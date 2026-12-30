# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "Resolves ${name} items in templates from HkdfGuard's protected caches.",
    description: "A port of ConfigurationResolver (token, reader, resolver, value providers) that writes values " \
                 "straight into a SecretBuffer, a value provider over any protected cache, and a cache collection " \
                 "that resolves templates on first lookup and caches the result encrypted."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
end
