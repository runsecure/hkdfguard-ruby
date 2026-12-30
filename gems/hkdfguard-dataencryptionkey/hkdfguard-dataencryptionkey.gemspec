# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's key ring: versioned data encryption keys, rotation, protectors and the stored form.",
    description: "KeyRing and KeyRingBuilder - key files and ephemeral keys by version, scheduled and early " \
                 "rotation, retirement - with the enc::v<n>:: format provider and named data protectors."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
end
