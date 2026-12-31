# frozen_string_literal: true

require "json"
require "hkdfguard/cache"
require_relative "azure_key_vault/credentials"

module HkdfGuard
  module Cache
    # A ProtectedReadOnlyCache over the secrets in one Azure Key Vault (.NET AzureKeyVaultSecretCache).
    # The first lookup of a name that isn't cached yet reads that one secret's current version with
    # Get Secret; fetching, encryption, caching and telemetry are RemoteSecretCache's. It never lists
    # the vault's secrets, so the principal needs only get on secrets (the Key Vault Secrets User
    # role), never list.
    #
    # Key Vault secret names are 1-127 ASCII letters, digits and hyphens, compared ignoring case, so
    # "Db-Password" and "DB-PASSWORD" are one entry and one secret. Any other name (a configuration
    # path such as "ConnectionStrings:Admin", say) is reported missing without a call - and is never
    # spliced into a request URL.
    #
    # A secret whose value is a JSON object, such as {"username":"app","password":"..."}, is cached
    # whole under its name and each member under "name#key" - "Db-Login#password" - all from one call.
    # Keys are matched exactly, though secret names aren't.
    #
    # A secret that doesn't exist (404) or whose value is empty is reported missing. Any other answer
    # (access denied, a disabled secret) raises RemoteSecretStoreError with Key Vault's status and
    # error code, once transient failures have been retried (see HttpsReader); a vault that can't be
    # reached raises it without a status, and a credential that can't get a token raises its own error.
    #
    # Key Vault is read over its REST API (api-version 7.5) with HttpsReader, not with an SDK: the
    # response body is read into a buffer the cache wipes, its value is handed to the sink and
    # blanked (see SecretJsonBody), and only the blanked body is parsed. What can't be wiped is below
    # that: Net::HTTP's and OpenSSL's own buffers.
    #
    # The credential is any object with token(scope), returning a bearer token for scope as a String
    # (AzureCliCredential and ManagedIdentityCredential are provided); the cache asks it before every
    # request, so it should cache its tokens.
    class AzureKeyVaultSecretCache < RemoteSecretCache
      # The longest name Key Vault accepts for a secret.
      MAX_SECRET_NAME_LENGTH = 127
      API_VERSION = "7.5"
      VALID_NAME = /\A[A-Za-z0-9-]{1,#{MAX_SECRET_NAME_LENGTH}}\z/
      private_constant :VALID_NAME

      # Whether Key Vault accepts name as a secret name: 1-127 ASCII letters, digits and hyphens.
      def self.valid_secret_name?(name) = name.is_a?(String) && VALID_NAME.match?(name)

      attr_reader :vault_uri, :scope

      # vault_uri: the vault to read secrets from, https://{vault}.vault.azure.net/. credential:
      # authenticates every call (see AzureKeyVaultSecretCache). key_ring: supplies the key every
      # fetched secret is encrypted under; owned by the caller. scope: the token scope to ask the
      # credential for; by default the vault's host without its first label, as
      # "https://vault.azure.net/.default" - which suits every Azure cloud. timeout, cert_store,
      # retries, retry_delay: for the HttpsReader. logger, miss_lifetime, clock: as
      # RemoteSecretCache's. Raises ArgumentError for an address that isn't https or a credential
      # without token.
      def initialize(vault_uri, credential, key_ring, scope: nil, timeout: HttpsReader::DEFAULT_TIMEOUT, # rubocop:disable Metrics/ParameterLists
                     cert_store: nil, retries: HttpsReader::DEFAULT_RETRIES,
                     retry_delay: HttpsReader::DEFAULT_RETRY_DELAY, logger: nil,
                     miss_lifetime: DEFAULT_MISS_LIFETIME, clock: nil)
        super(key_ring, SecretNameMatching::IGNORE_ASCII_CASE, logger: logger, miss_lifetime: miss_lifetime,
                                                               clock: clock)
        raise ArgumentError, "The credential must respond to token(scope)." unless credential.respond_to?(:token)

        @reader = HttpsReader.new(vault_uri, timeout: timeout, cert_store: cert_store, retries: retries,
                                             retry_delay: retry_delay, user_agent: "hkdfguard-ruby")
        @vault_uri = @reader.base
        @credential = credential
        @scope = scope || default_scope(@vault_uri.host)
      end

      protected

      def valid_name?(name) = self.class.valid_secret_name?(name)

      def fetch(name, sink)
        headers = { "authorization" => "Bearer #{@credential.token(@scope)}", "accept" => "application/json" }
        response = @reader.get("/secrets/#{name}?api-version=#{API_VERSION}", headers,
                               read_limit: SecretJsonBody::MAX_BODY_LENGTH)
        case response.status
        when 200 then check_name(SecretJsonBody.capture(response.body, sink, "value"), name)
        else
          refusal = RemoteSecretStoreError.refusal("Key Vault", LoggedNames.secret(name), response, name: name)
          # Missing only when Key Vault says so itself: any other 404 - a proxy's page, a gateway's
          # error, a wrong host - says nothing about the secret.
          raise refusal unless response.status == 404 && refusal.error_code == "SecretNotFound"
        end
      ensure
        ArrayUtility.zero_memory(response.body) if response
      end

      private

      def default_scope(host)
        parent = host.split(".", 2)[1]
        raise ArgumentError, "Pass scope: for a vault at '#{host}'." if parent.nil? || parent.empty?

        "https://#{parent}/.default"
      end

      # The value is already in the sink; raising discards it, since a fetch's values are kept only
      # once it returns. Key Vault's names ignore case, so the answer may differ in case only.
      def check_name(redacted, name)
        id = JSON.parse(redacted)["id"]
        answered = id.is_a?(String) ? id[%r{\Ahttps://[^/]+/secrets/([^/?#]+)}, 1] : nil
        return if answered&.casecmp?(name)

        raise CryptographicError, LoggedNames.mismatch("Key Vault", name, answered)
      end
    end
  end
end
