# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"
require "hkdfguard/secure_file"

module HkdfGuard
  # Protected caches (.NET HkdfGuard.Cache): every value held encrypted under a key ring, decrypted
  # only for the lookup that asks for it. The remote-store caches are in their own gems.
  module Cache
  end
end

require_relative "cache/protected_cache"
require_relative "cache/protected_cache_collection"
require_relative "cache/loaded_secrets"
require_relative "cache/file_per_secret_cache"
