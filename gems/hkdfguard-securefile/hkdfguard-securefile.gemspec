# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "Reads secrets files and certificates only from trusted locations.",
    description: "Reads a file only after it, and every folder above it, passes HkdfGuard's checks: owned, " \
                 "and modifiable, only by the operating system's administrators and the principals you add, " \
                 "with no untrusted symbolic link on the way. Key files are read only by the native library."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-native-interop", HkdfGuardGemspec::VERSION
end
