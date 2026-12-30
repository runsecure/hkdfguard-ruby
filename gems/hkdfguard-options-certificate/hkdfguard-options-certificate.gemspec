# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "Where a service's TLS certificate comes from, as configuration: validated and loaded.",
    description: "CertificateOptions (a PKCS#12 or PEM file, or a key held by a Linux OpenSSL provider such as " \
                 "tpm2 or pkcs11, optionally pinned by thumbprint), their validator, and a loader that reads every " \
                 "file through TrustedFile and the key's password from a protected cache."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-options", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-securefile", HkdfGuardGemspec::VERSION
end
