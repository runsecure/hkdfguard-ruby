# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard for Ruby: encrypted secrets and configuration under a hardware-held key.",
    description: "Installs HkdfGuard's core gems: the key ring, the managed and native crypto providers, " \
                 "and their shared types. Add the cache, configuration and secret-store gems as needed."
  )
  %w[hkdfguard-abstractions hkdfguard-diagnostics hkdfguard-cryptoprovider-managed hkdfguard-dataencryptionkey
     hkdfguard-native-interop hkdfguard-native]
    .each { |name| spec.add_dependency name, HkdfGuardGemspec::VERSION }
end
