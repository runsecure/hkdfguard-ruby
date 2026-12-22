# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"

module HkdfGuard
  # Versioned data encryption keys: the key ring, its builder, named protectors and the stored form.
  module DataEncryptionKey
  end
end

require_relative "data_encryption_key/quiet"
require_relative "data_encryption_key/data_encryption_key"
require_relative "data_encryption_key/default_format_provider"
require_relative "data_encryption_key/data_protector"
require_relative "data_encryption_key/key_ring"
require_relative "data_encryption_key/key_ring_builder"
