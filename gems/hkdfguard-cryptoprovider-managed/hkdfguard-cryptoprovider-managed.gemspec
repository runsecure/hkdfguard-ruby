# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's managed AEAD keys: AES-256-GCM and ChaCha20-Poly1305 over OpenSSL 3.",
    description: "Managed ephemeral keys and the deployment pipeline's data protector, speaking the same " \
                 "value form as the native library, byte for byte."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
  spec.add_dependency "openssl", ">= 3.2", "< 5"
end
