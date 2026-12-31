# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's native crypto providers: key files and native ephemeral keys in the native library.",
    description: "A crypto provider factory whose key files and native ephemeral keys are opened, used and " \
                 "wiped by the installed native HkdfGuard library - their DEKs never enter Ruby's memory - " \
                 "and a source of protected secrets (Linux)."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cryptoprovider-managed", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-native-interop", HkdfGuardGemspec::VERSION
end
