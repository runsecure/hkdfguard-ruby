# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "HkdfGuard's binding to its native KMS library, loaded only after verification.",
    description: "Loads the HkdfGuard native library from its one fixed install location on macOS, Linux and " \
                 "Windows - after checking its ownership, permissions, code signature and environment - and " \
                 "calls its functions through Fiddle."
  )
  spec.add_dependency "fiddle", ">= 1.1", "< 2"
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
end
