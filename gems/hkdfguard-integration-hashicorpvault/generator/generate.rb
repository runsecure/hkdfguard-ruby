# frozen_string_literal: true

# Regenerates the client's typed API: ruby generate.rb [--spec <openapi.json>] [--settings <generator.json>]
# [--output <directory>], or rake vault:generate from the repository root.
require_relative "command"

exit HkdfGuard::Integration::HashiCorpVault::Generator::Command.run(ARGV)
