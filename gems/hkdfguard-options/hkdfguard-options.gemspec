# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's key ring settings as plain data, read from configuration and validated.",
    description: "HkdfGuardOptions: the service name, algorithm, ephemeral key schedule and the key files " \
                 "and ephemeral keys of a key ring, read from a Hash (with .NET's PascalCase keys or Ruby's " \
                 "snake_case), validated, and applied to a KeyRingBuilder."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-dataencryptionkey", HkdfGuardGemspec::VERSION
end
