# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "An HkdfGuard protected cache over the secrets in Google Cloud Secret Manager.",
    description: "Reads each secret's latest version from Secret Manager's REST API the first time it is looked " \
                 "up, checking its name and CRC32C, and caches it (and each key of a JSON secret) encrypted under " \
                 "a key ring."
  )
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cache", HkdfGuardGemspec::VERSION
end
