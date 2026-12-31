# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "An HkdfGuard protected cache over one trusted JSON file of encrypted secrets.",
    description: "Reads the JSON file a pipeline writes - one object mapping each secret's name to its " \
                 "encrypted value - through TrustedFile, authenticates every value, and serves lookups " \
                 "from memory, still encrypted."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cache", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-securefile", HkdfGuardGemspec::VERSION
  spec.add_dependency "json", ">= 2.7", "< 4"
end
