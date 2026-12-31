# frozen_string_literal: true

require_relative "../../gemspec_helper"

Gem::Specification.new do |spec|
  HkdfGuardGemspec.configure(
    spec,
    gem_dir: __dir__,
    summary: "An HkdfGuard protected cache over the secrets in AWS Secrets Manager.",
    description: "Reads each secret with GetSecretValue the first time it is looked up, taking its value out of " \
                 "the response body before the SDK parses it, and caches it (and each key of a key/value secret) " \
                 "encrypted under a key ring."
  )
  spec.add_dependency "aws-sdk-secretsmanager", "~> 1.100"
  spec.add_dependency "hkdfguard-abstractions", HkdfGuardGemspec::VERSION
  spec.add_dependency "hkdfguard-cache", HkdfGuardGemspec::VERSION
end
