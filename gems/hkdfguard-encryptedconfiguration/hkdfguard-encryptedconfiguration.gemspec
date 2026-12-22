# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "Reads HkdfGuard-protected values out of any configuration source.",
    description: "Wraps any configuration source read with [] - a Hash, ENV, a flattened YAML or JSON " \
                 "document - so values a pipeline protected can be decrypted by their configuration key, " \
                 "each bound to its own key, while plain settings pass through unchanged."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-dataencryptionkey", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-diagnostics", HkdfGuardGemspec::VERSION
end
