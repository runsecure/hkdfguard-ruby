# frozen_string_literal: true

require "hkdfguard/cache"
require "hkdfguard/integration/hashicorp_vault"

module HkdfGuard
  module Cache
    # The version of a KV secrets engine, which decides its read path and response shape.
    module VaultKvVersion
      # One unversioned value per path, read at {mount}/{path}.
      V1 = 1
      # Versioned secrets, read at {mount}/data/{path}; the latest version is read.
      V2 = 2
    end

    # Which KV secrets engine a HashiCorpVaultSecretCache reads, and how it connects. Times are seconds.
    class HashiCorpVaultSecretCacheOptions
      MIN_RETRY_COUNT = Integration::HashiCorpVault::VaultHttp::MIN_RETRY_COUNT
      MAX_RETRY_COUNT = Integration::HashiCorpVault::VaultHttp::MAX_RETRY_COUNT
      MAX_RETRY_DELAY = Integration::HashiCorpVault::VaultHttp::MAX_RETRY_DELAY

      # Where the engine is mounted: "secret" (the default) or "kv/team-a", say.
      attr_accessor :mount_path
      # VaultKvVersion::V2 (the default) or V1.
      attr_accessor :kv_version
      # The key read from a secret looked up without one: "myapp/db" reads this key of the secret at
      # myapp/db, "myapp/db#password" its password key. Default "value".
      attr_accessor :default_key
      # The Vault Enterprise namespace every read is made in, sent as X-Vault-Namespace; nil for root.
      attr_accessor :namespace
      # How long one attempt - one request and Vault's whole response - may take. Default 30.
      attr_accessor :timeout
      # How many times a transient failure is retried: no answer, a lost connection, a timeout, 429 or
      # a 5xx other than 501. MIN_RETRY_COUNT-MAX_RETRY_COUNT; default 3.
      attr_accessor :retry_count
      # The wait before the first retry, doubling each time up to MAX_RETRY_DELAY, plus a random
      # 0-100 ms. Zero to MAX_RETRY_DELAY; default 0.2.
      attr_accessor :retry_delay
      # Integration::HashiCorpVault::VaultTlsOptions: which CAs Vault's certificate must chain to and
      # which client certificate to present; nil for OpenSSL's default trust and none.
      attr_accessor :tls
      # Refuses an http address on loopback too, where any process on this machine could be what listens.
      # Default false.
      attr_accessor :require_https
      # Allows sys, auth and identity in mount_path after its first segment, and in a KV version 1
      # secret's path, for an engine that really is mounted there. They are refused otherwise, since after
      # a namespace they are its own API. Default false.
      attr_accessor :allow_reserved_mount_segments

      def initialize(mount_path: "secret", kv_version: VaultKvVersion::V2, default_key: "value", namespace: nil, # rubocop:disable Metrics/ParameterLists
                     timeout: 30, retry_count: MIN_RETRY_COUNT, retry_delay: 0.2, tls: nil, require_https: false,
                     allow_reserved_mount_segments: false)
        @mount_path = mount_path
        @kv_version = kv_version
        @default_key = default_key
        @namespace = namespace
        @timeout = timeout
        @retry_count = retry_count
        @retry_delay = retry_delay
        @tls = tls
        @require_https = require_https
        @allow_reserved_mount_segments = allow_reserved_mount_segments
      end
    end

    # A ProtectedReadOnlyCache over the secrets in one HashiCorp Vault KV secrets engine (.NET
    # HashiCorpVaultSecretCache). The first lookup of a name that isn't cached yet reads that one
    # secret (GET on its path; for KV version 2, its latest version); fetching, encryption, caching and
    # telemetry are RemoteSecretCache's. It never lists secrets, so the token's policy needs only read
    # on the paths it reads.
    #
    # A name is a secret's path within the engine, with the key to read after '#': "myapp/db#password"
    # reads the password key of the secret at myapp/db, and "myapp/db" its default_key. One read caches
    # every key the secret holds. A string is cached as its UTF-8 bytes; a number, true or false as its
    # JSON text; a null, object or array isn't cached. Paths and keys are matched exactly, as Vault
    # matches them. A path that isn't one - segments of ASCII letters, digits, '-', '_' and '.', no
    # segment "." or "..", at most MAX_SECRET_NAME_LENGTH characters - is reported missing without a call.
    # A KV version 1 path with the segment sys, auth or identity raises ArgumentError without one, unless
    # allow_reserved_mount_segments is set.
    #
    # A secret that doesn't exist (404 with an empty error list), whose latest version is deleted or
    # destroyed, or that has no such key, is reported missing. Any other answer (403, a 404 naming an
    # error or that isn't Vault's, Vault sealed or unreachable) raises an
    # Integration::HashiCorpVault::HttpRequestError carrying Vault's status and errors, and a success
    # without Vault's data object (for KV version 2, its metadata object) raises InvalidDataError; a token
    # provider's failure propagates as it is. A transient failure is first retried retry_count times (see
    # HashiCorpVaultSecretCacheOptions).
    #
    # Authentication isn't the cache's: every fetch asks its token provider for a token, handed over
    # protected by the cache's token protector (key_ring.create_protector(TOKEN_PURPOSE)); a fetch given
    # one that isn't fails with InvalidOperationError. It is decrypted only for each attempt's request,
    # written straight into the request head and wiped once sent (see HttpTransport). Requests go to
    # /v1/ under Vault's address, which must be https except on loopback, and no redirect is followed.
    # The response body is read into a buffer wiped once the secret's keys are encrypted from it.
    class HashiCorpVaultSecretCache < RemoteSecretCache
      Vault = Integration::HashiCorpVault
      private_constant :Vault

      # The longest secret path looked up.
      MAX_SECRET_NAME_LENGTH = 512
      # The purpose to create the token protector with, so a token protected for the cache can't be
      # decrypted as anything else, nor anything else as it.
      TOKEN_PURPOSE = "HkdfGuard.Cache.HashiCorpVault.Token"

      # Whether name is a secret's path: '/'-separated segments of ASCII letters, digits, '-', '_' and
      # '.', no segment "." or "..", at most MAX_SECRET_NAME_LENGTH characters.
      def self.valid_secret_name?(name)
        name.is_a?(String) && !name.empty? && name.length <= MAX_SECRET_NAME_LENGTH && Vault::VaultHttp.valid_path?(name)
      end

      # address: Vault's address, e.g. https://vault.example.com:8200 (VAULT_ADDR); https except on a
      # loopback address. token_provider: a VaultTokenProvider; a StaticVaultToken is encrypted again
      # each time key_ring rotates (StaticVaultToken#keep_current), so it outlives the key it was
      # protected under, and any other provider keeps its own token current. token_protector:
      # key_ring.create_protector(TOKEN_PURPOSE). key_ring: supplies the key every fetched secret is
      # encrypted under; owned by the caller. options: HashiCorpVaultSecretCacheOptions, nil for the
      # defaults. logger, miss_lifetime, clock: as RemoteSecretCache's. Raises ArgumentError for an
      # address, setting or TLS option that can't be used.
      def initialize(address, token_provider, token_protector, key_ring, options = nil, logger: nil,
                     miss_lifetime: DEFAULT_MISS_LIFETIME, clock: nil)
        super(key_ring, SecretNameMatching::EXACT, logger: logger, miss_lifetime: miss_lifetime, clock: clock)
        raise ArgumentError, "A token provider is required." if token_provider.nil?
        raise ArgumentError, "A token protector is required." if token_protector.nil?

        options ||= HashiCorpVaultSecretCacheOptions.new
        check(options)
        api_base = Vault::VaultHttp.api_base(address, require_https: options.require_https)
        @token_provider = token_provider
        @token_protector = token_protector
        @timeout = options.timeout
        @retry_count = options.retry_count
        @retry_delay = options.retry_delay
        @headers = Vault::VaultHttp.request_headers(options.namespace).freeze
        @default_key = options.default_key.dup.freeze
        v2 = options.kv_version == VaultKvVersion::V2
        # A version 2 path comes after {mount}/data/, never straight after what may be a namespace.
        @allow_reserved_path = v2 || options.allow_reserved_mount_segments
        @read_prefix = (v2 ? "#{options.mount_path}/data/" : "#{options.mount_path}/").freeze
        @data_path = (v2 ? %w[data data] : %w[data]).freeze
        @envelope_path = (v2 ? %w[data metadata] : %w[data]).freeze
        @transport = Vault::HttpTransport.new(api_base, tls: options.tls, logger: logger)
        # Without this, every fetch fails once the key the token was protected under retires.
        token_provider.keep_current(token_protector, key_ring) if token_provider.is_a?(Vault::StaticVaultToken)
      end

      protected

      attr_reader :default_key

      def valid_name?(name) = self.class.valid_secret_name?(name)

      # Asks for the token once per fetch - a provider's failure is its own to retry - then reads the
      # secret, retrying transient failures. A failed attempt has handed nothing to sink: the body is
      # read whole before anything is parsed out of it, and a parse failure isn't transient.
      # A path that may reach a namespace's own API is a failure, not a missing secret: a collection told
      # it is missing would answer with a later source's value. Refused before the token is asked for.
      def fetch(name, sink)
        Vault::VaultHttp.check_secret_path_after_mount(name, @allow_reserved_path)
        protected_token = @token_provider.token
        Vault::VaultHttp.with_retries(@retry_count, @retry_delay) { read(name, protected_token, sink) }
      end

      private

      def check(options)
        %i[require_https allow_reserved_mount_segments].each do |switch|
          value = options.public_send(switch)
          next if [true, false].include?(value)

          raise ArgumentError, "#{switch} must be true or false, not a #{value.class}."
        end
        Vault::VaultHttp.check_settings(options.mount_path, options.namespace, options.timeout, options.retry_count,
                                        options.retry_delay,
                                        allow_reserved_mount_segments: options.allow_reserved_mount_segments)
        unless self.class.valid_key?(options.default_key)
          raise ArgumentError, "The default key '#{options.default_key}' isn't a key: 1-#{MAX_KEY_LENGTH} printable " \
                               "ASCII characters other than space, '!' and '#'."
        end
        return if [VaultKvVersion::V1, VaultKvVersion::V2].include?(options.kv_version)

        raise ArgumentError, "The KV version must be V1 or V2."
      end

      # One attempt: one request, and Vault's whole response, within the timeout.
      #
      # Vault answers 200 only with its envelope: a data object, which for KV version 2 holds the
      # secret's metadata. A body without it ({}, {"data":null}, a proxy's own JSON) is no secret, not
      # one without keys, so a collection doesn't fall through to its next source.
      def read(path, protected_token, sink)
        response = send_request(path, protected_token)
        if response.success?
          return SecretJsonBody.capture_keys(response.body, sink, @data_path, required_object: @envelope_path)
        end

        refuse(path, response)
      ensure
        ArrayUtility.zero_memory(response&.body)
      end

      def send_request(path, protected_token)
        token = Vault::VaultHttp.decrypt_token(@token_protector, protected_token)
        begin
          @transport.request("GET", @read_prefix + path, timeout: @timeout, read_limit: SecretJsonBody::MAX_BODY_LENGTH,
                                                         headers: @headers, token: token)
        ensure
          token.close
        end
      rescue Vault::HttpRequestError, Vault::VaultTimeoutError => e
        # The transport's own failures (no status) quote the request path, which ends in the secret's
        # name. Same class, so a transient one is still retried.
        LoggedNames.raise_withheld(e, path)
      end

      # An error response holds no secret: read as Vault's error list. Nothing at the path is a 404
      # with an empty error list - or, for a KV version 2 secret whose latest version is deleted, its
      # metadata and none. A 404 naming an error (no such mount) or that isn't Vault's (a proxy's page,
      # or its JSON) is a failure.
      def refuse(path, response)
        errors = Vault::VaultHttp.read_errors(response.body)
        ArrayUtility.zero_memory(response.body)
        return nil if response.status == 404 && errors&.empty?

        detail = errors.nil? || errors.empty? ? "" : ": #{LoggedNames.withhold(errors.join('; '), path)}"
        what = LoggedNames.shown? ? "'#{path}'" : "a secret"
        # On one line, so an answer can't forge another where the message is logged.
        answer = Diagnostics::LogText.single_line("#{response.reason}#{detail}")
        message = "Vault refused to read #{what}: #{response.status} #{answer}"
        raise Vault::HttpRequestError.new(message, status_code: response.status)
      end
    end
  end
end
