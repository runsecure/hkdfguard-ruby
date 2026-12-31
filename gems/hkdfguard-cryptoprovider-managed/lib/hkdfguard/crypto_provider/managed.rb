# frozen_string_literal: true

require "openssl"
require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"
require_relative "managed/aead_keys"
require_relative "managed/encryption_budget"
require_relative "managed/aead_session"
require_relative "managed/aead_value_codec"
require_relative "managed/in_memory_crypto_provider"
require_relative "managed/managed_crypto_provider_factory"
require_relative "managed/pipeline_data_protector"

module HkdfGuard
  module CryptoProvider
    # AES-256-GCM and ChaCha20-Poly1305 in the process, over OpenSSL 3: managed ephemeral keys, and
    # the deployment pipeline's data protector.
    module Managed
    end
  end
end
