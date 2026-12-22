# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"
require "hkdfguard/native/interop"
require "hkdfguard/crypto_provider/managed"

module HkdfGuard
  # Crypto providers backed by the installed native HkdfGuard library: key files and native ephemeral
  # keys, whose DEKs stay in the library's protected memory, and protected secrets (Linux).
  module Native
  end
end

require_relative "native/native_key_identity"
require_relative "native/native_errors"
require_relative "native/native_crypto_provider"
require_relative "native/native_crypto_provider_factory"
require_relative "native/native_secret_source"
