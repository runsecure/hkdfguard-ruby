# frozen_string_literal: true

require "delegate"
require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"
require "hkdfguard/data_encryption_key"

module HkdfGuard
  # Protected values read out of configuration (.NET HkdfGuard.EncryptedConfiguration).
  module EncryptedConfiguration
  end
end

require_relative "encrypted_configuration/flat_configuration"
require_relative "encrypted_configuration/protected_configuration"
