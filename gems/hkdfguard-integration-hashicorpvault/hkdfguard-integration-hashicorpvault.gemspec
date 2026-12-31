# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "A HashiCorp Vault client that holds tokens only encrypted, and the rules its requests follow.",
    description: "A port of vault-client-go over Net::HTTP: https only (http on loopback), no redirects unless " \
                 "asked for, tokens decrypted only into the request that carries them and wiped once it has " \
                 "gone, retries, TLS options read through TrustedFile, and typed methods generated from " \
                 "Vault's OpenAPI document."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cache", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-securefile", HkdfGuardGemspec::VERSION
  spec.add_dependency "json", ">= 2.7", "< 4"
end
