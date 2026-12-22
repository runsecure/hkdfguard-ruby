# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "An HkdfGuard protected cache over the secrets in a HashiCorp Vault KV secrets engine.",
    description: "Reads each secret from Vault's KV engine (version 1 or 2) the first time it is looked up, " \
                 "with a token held only encrypted, straight into memory that is wiped, and caches every " \
                 "key it holds encrypted under a key ring."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cache", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-integration-hashicorpvault", HkdfGuardGemspec::VERSION
end
