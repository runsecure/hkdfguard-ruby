# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "An HkdfGuard protected cache over the secrets in an Azure Key Vault.",
    description: "Reads each secret from Key Vault's REST API the first time it is looked up, taking its value out " \
                 "of the response body without it becoming a String, and caches it (and each key of a JSON " \
                 "secret) encrypted under a key ring. Ships Azure CLI and managed identity credentials."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cache", HkdfGuardGemspec::VERSION
end
