# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/cache"
require "hkdfguard/diagnostics"
require "hkdfguard/secure_file"
require "ipaddr"
require "json"
require "logger"
require "net/http"
require "openssl"
require "rbconfig"
require "socket"
require "time"
require "timeout"
require "uri"

module HkdfGuard
  module Integration
    # A HashiCorp Vault client that holds tokens only encrypted (.NET HkdfGuard.Integration.HashiCorpVault):
    # VaultClient for any request, VaultHttp's rules for every request, HttpTransport to send them,
    # token providers and sources, and TLS options read through TrustedFile.
    module HashiCorpVault
    end
  end
end

require_relative "hashicorp_vault/errors"
require_relative "hashicorp_vault/go_duration"
require_relative "hashicorp_vault/log"
require_relative "hashicorp_vault/vault_http"
require_relative "hashicorp_vault/tokens"
require_relative "hashicorp_vault/vault_user_agent"
require_relative "hashicorp_vault/vault_retry_options"
require_relative "hashicorp_vault/vault_rate_limiter"
require_relative "hashicorp_vault/vault_tls_options"
require_relative "hashicorp_vault/http_transport"
require_relative "hashicorp_vault/vault_json"
require_relative "hashicorp_vault/vault_response"
require_relative "hashicorp_vault/vault_replication"
require_relative "hashicorp_vault/vault_request_options"
require_relative "hashicorp_vault/vault_client_options"
require_relative "hashicorp_vault/vault_paths"
require_relative "hashicorp_vault/vault_client"
# The typed API, generated from Vault's OpenAPI document (see the gem's generator folder).
Dir[File.join(__dir__, "hashicorp_vault", "generated", "**", "*.rb")].each { |file| require file }
