# frozen_string_literal: true

require "json"
require "hkdfguard/cache"
require_relative "google_secret_manager/crc32c"

module HkdfGuard
  module Cache
    # A ProtectedReadOnlyCache over the secrets in one Google Cloud project's Secret Manager (.NET
    # GoogleSecretManagerSecretCache). The first lookup of a name that isn't cached yet reads that
    # secret's latest version with AccessSecretVersion; fetching, encryption, caching and telemetry
    # are RemoteSecretCache's. It never lists secrets, so the principal needs only
    # secretmanager.versions.access (the Secret Manager Secret Accessor role) on the secrets it reads.
    #
    # Names are secret IDs, matched exactly as Secret Manager matches them: 1-255 ASCII letters,
    # digits, hyphens and underscores. Any other name (a configuration path such as
    # "ConnectionStrings:Admin", say) is reported missing without a call - and is never spliced into a
    # request URL. A payload holding a JSON object is cached whole under its name and each member under
    # "name#key", all from one call.
    #
    # A secret that doesn't exist or has no enabled version (Secret Manager's own 404, whose error
    # status is NOT_FOUND), or whose payload is empty, is reported missing. Any other answer
    # (permission denied, a disabled latest version, a 404 from a proxy or gateway) raises
    # RemoteSecretStoreError with Secret Manager's status and error status, once transient failures
    # have been retried (see HttpsReader); a store that can't be reached raises it without a status,
    # and a credential that can't get a token raises its own error. An answer for another secret, or
    # whose payload doesn't match its dataCrc32c or comes without one, is refused with
    # CryptographicError, and nothing from it is cached.
    #
    # Secret Manager is read over its REST API (v1) with HttpsReader, not with the gRPC client: the
    # response body is read into a buffer the cache wipes, its base64 payload is taken out of it into
    # a SecretBytes and blanked (see SecretJsonBody.extract), and only the blanked body is parsed. The
    # payload is decoded into a String that is wiped once encrypted. What can't be wiped is below
    # that: Net::HTTP's and OpenSSL's own buffers.
    #
    # The credential is any object with token(scope), returning an OAuth 2 access token for scope as a
    # String, or a googleauth credential (anything with apply, as Google::Auth.get_application_default
    # returns, created with the cloud-platform scope). The cache asks it before every request, so it
    # should cache its tokens; googleauth's do.
    class GoogleSecretManagerSecretCache < RemoteSecretCache
      # The longest secret ID Secret Manager accepts.
      MAX_SECRET_NAME_LENGTH = 255
      DEFAULT_ENDPOINT = "https://secretmanager.googleapis.com"
      SCOPE = "https://www.googleapis.com/auth/cloud-platform"
      VALID_NAME = /\A[A-Za-z0-9_-]{1,#{MAX_SECRET_NAME_LENGTH}}\z/
      # Google's rules: a project number; or a project ID, 6-30 lower-case letters, digits and hyphens,
      # starting with a letter and not ending with a hyphen, after "domain:" for an older domain-scoped one.
      PROJECT = /\A(?:[0-9]{1,20}|(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+:)?[a-z][a-z0-9-]{4,28}[a-z0-9])\z/
      VERSION_NAME = %r{\Aprojects/[^/]+/secrets/([^/]+)/versions/[^/]+\z}
      private_constant :VALID_NAME, :PROJECT, :VERSION_NAME

      # Whether Secret Manager accepts name as a secret ID: 1-255 ASCII letters, digits, - and _.
      def self.valid_secret_name?(name) = name.is_a?(String) && VALID_NAME.match?(name)

      attr_reader :project_id

      # project_id: the Google Cloud project ID or number the secrets are in. credential:
      # authenticates every call (see GoogleSecretManagerSecretCache). key_ring: supplies the key
      # every fetched secret is encrypted under; owned by the caller. endpoint: Secret Manager's
      # address (a regional endpoint, say). timeout, cert_store, retries, retry_delay: for the
      # HttpsReader. logger, miss_lifetime, clock: as RemoteSecretCache's. Raises ArgumentError for a
      # project ID or number Google wouldn't issue, an endpoint that isn't https, or a credential
      # with neither token nor apply.
      def initialize(project_id, credential, key_ring, endpoint: DEFAULT_ENDPOINT, # rubocop:disable Metrics/ParameterLists
                     timeout: HttpsReader::DEFAULT_TIMEOUT, cert_store: nil, retries: HttpsReader::DEFAULT_RETRIES,
                     retry_delay: HttpsReader::DEFAULT_RETRY_DELAY, logger: nil,
                     miss_lifetime: DEFAULT_MISS_LIFETIME, clock: nil)
        super(key_ring, SecretNameMatching::EXACT, logger: logger, miss_lifetime: miss_lifetime, clock: clock)
        # Spliced into every request path, so nothing that could change the path is allowed.
        unless project_id.is_a?(String) && PROJECT.match?(project_id)
          raise ArgumentError, "'#{project_id}' isn't a Google Cloud project ID or number."
        end
        unless credential.respond_to?(:token) || credential.respond_to?(:apply)
          raise ArgumentError, "The credential must respond to token(scope) or, as googleauth's do, apply."
        end

        @reader = HttpsReader.new(endpoint, timeout: timeout, cert_store: cert_store, retries: retries,
                                            retry_delay: retry_delay, user_agent: "hkdfguard-ruby")
        @project_id = project_id
        @credential = credential
      end

      protected

      def valid_name?(name) = self.class.valid_secret_name?(name)

      def fetch(name, sink)
        response = @reader.get("/v1/projects/#{@project_id}/secrets/#{name}/versions/latest:access",
                               { "authorization" => authorization, "accept" => "application/json" },
                               read_limit: SecretJsonBody::MAX_BODY_LENGTH)
        case response.status
        when 200 then accept(response.body, name, sink)
        else
          refusal = RemoteSecretStoreError.refusal("Secret Manager", LoggedNames.secret(name), response, name: name)
          # Missing only when Secret Manager says so itself: any other 404 - a proxy's page, a gateway's
          # error, a wrong host - says nothing about the secret.
          raise refusal unless response.status == 404 && refusal.error_code == "NOT_FOUND"
        end
      ensure
        ArrayUtility.zero_memory(response.body) if response
      end

      private

      def authorization
        return "Bearer #{@credential.token(SCOPE)}" if @credential.respond_to?(:token)

        header = @credential.apply({})
        header[:authorization] || header["authorization"] ||
          raise(ArgumentError, "The credential's apply gave no authorization header.")
      end

      # Checks the answer, hands its payload to sink, and wipes the payload either way.
      def accept(body, name, sink)
        encoded, redacted = SecretJsonBody.extract(body, "data", object_path: ["payload"])
        answer = JSON.parse(redacted)
        check_name(answer["name"], name)
        return if encoded.nil?

        payload = decode(encoded)
        check_crc32c(answer["payload"]["dataCrc32c"], payload, name)
        sink.set_bytes_with_json_keys(payload)
      ensure
        encoded&.close
        ArrayUtility.zero_memory(payload)
      end

      # Its project comes back as a number, so only the secret ID can be compared.
      def check_name(version, name)
        return if version.is_a?(String) && version[VERSION_NAME, 1] == name

        raise CryptographicError, LoggedNames.mismatch("Secret Manager", name, version)
      end

      def decode(encoded)
        encoded.with_bytes { |text| text.unpack1("m0") }
      rescue ArgumentError
        raise InvalidDataError, "The response body's payload isn't base64.", cause: nil
      end

      # dataCrc32c is an int64, which JSON carries as a string. Secret Manager sends one with
      # every payload, so data without one can't be told from data corrupted in transit.
      def check_crc32c(expected, payload, name)
        if expected.nil?
          return if payload.empty?

          raise CryptographicError, "The payload of #{LoggedNames.secret(name)} came without its CRC32C, " \
                                    "so it can't be checked for corruption in transit."
        end

        expected = Integer(expected.to_s, 10, exception: false)
        raise InvalidDataError, "The response body's dataCrc32c isn't a number." if expected.nil?
        return if expected == Crc32c.checksum(payload)

        raise CryptographicError,
              "The payload of #{LoggedNames.secret(name)} doesn't match its CRC32C: it was corrupted in transit."
      end
    end
  end
end
