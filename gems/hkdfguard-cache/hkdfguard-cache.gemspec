# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's protected caches: in-memory, layered, and one trusted file per secret.",
    description: "Caches that hold secrets only encrypted under a key ring and decrypt them on each lookup: " \
                 "a writable ProtectedCache that follows key rotation, a ProtectedCacheCollection that layers " \
                 "sources, and a FilePerSecretCache that reads each secret's file through TrustedFile."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-securefile", HkdfGuardGemspec::VERSION
end
