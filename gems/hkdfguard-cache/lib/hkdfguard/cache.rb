# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"
require "hkdfguard/secure_file"
require "json"
require "uri"

module HkdfGuard
  # Protected caches (.NET HkdfGuard.Cache): every value held encrypted under a key ring, decrypted
  # only for the lookup that asks for it. RemoteSecretCache is the base of the remote-store
  # caches, which are in their own gems.
  module Cache
  end
end

require_relative "cache/logged_names"
require_relative "cache/protected_cache"
require_relative "cache/protected_cache_collection"
require_relative "cache/loaded_secrets"
require_relative "cache/file_per_secret_cache"
require_relative "cache/json_scanner"
require_relative "cache/secret_json_keys"
require_relative "cache/secret_json_body"
require_relative "cache/remote_secret_cache"
require_relative "cache/limited_http"
require_relative "cache/https_reader"
