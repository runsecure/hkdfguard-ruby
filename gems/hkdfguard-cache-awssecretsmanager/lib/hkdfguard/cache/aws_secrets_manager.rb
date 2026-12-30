# frozen_string_literal: true

require "aws-sdk-secretsmanager"
require "ipaddr"
require "stringio"
require "hkdfguard/cache"

module HkdfGuard
  module Cache
    # A ProtectedReadOnlyCache over the secrets in AWS Secrets Manager (.NET
    # AwsSecretsManagerSecretCache). The first lookup of a name that isn't cached yet reads that one
    # secret's current version (AWSCURRENT) with GetSecretValue; fetching, encryption, caching and
    # telemetry are RemoteSecretCache's. It never lists secrets (ListSecrets, BatchGetSecretValue), so
    # the principal needs only secretsmanager:GetSecretValue on the secrets it reads (and kms:Decrypt on
    # a customer managed key that encrypts them).
    #
    # Names are matched exactly, as Secrets Manager matches them: "prod/Db" and "prod/db" are two
    # secrets and two entries. A name Secrets Manager can't hold - anything but 1-512 ASCII letters,
    # digits and /_+=.@- , such as the configuration path "ConnectionStrings:Admin" - is reported
    # missing without a call. ARNs aren't accepted: look secrets up by name.
    #
    # A secret that doesn't exist (ResourceNotFoundException) or whose value is empty is reported
    # missing. Any other failure (access denied, a secret scheduled for deletion, AWS unreachable, no
    # credentials) raises the SDK's error, the name withheld from its message unless sensitive logging is on
    # (see LoggedNames). A SecretString is cached as its UTF-8 bytes, a SecretBinary
    # as its bytes. A key/value secret - a SecretString holding a JSON object, as the console stores one
    # - is cached whole under its name and each member under "name#key" ("prod/app#password"), all from
    # one GetSecretValue. A SecretBinary is never split. A response naming another secret is refused
    # with CryptographicError, and nothing from it is cached.
    #
    # The secret never becomes a String the SDK holds. The cache makes its own client, whose handler
    # stack has one more handler (SecretCapture) between sending and parsing: it reads the body into a
    # buffer of its own, wiping each chunk Net::HTTP hands over, takes SecretString or SecretBinary out
    # of it (see SecretJsonBody), and gives the SDK's parser the body with both blanked; the buffer is
    # wiped. What can't be wiped is below that: Net::HTTP's and OpenSSL's own buffers. A client
    # configured with http_wire_trace, which would print every body, is refused.
    #
    # So is one that would send secrets in the clear or to an unverified server: ssl_verify_peer off, or
    # a plain http endpoint (given, or from AWS_ENDPOINT_URL or shared config) that isn't on loopback, as
    # a local emulator's is.
    class AwsSecretsManagerSecretCache < RemoteSecretCache
      # The longest name Secrets Manager accepts for a secret.
      MAX_SECRET_NAME_LENGTH = 512
      VALID_NAME = %r{\A[A-Za-z0-9/_+=.@-]{1,#{MAX_SECRET_NAME_LENGTH}}\z}
      private_constant :VALID_NAME

      # Whether Secrets Manager accepts name as a secret name: 1-512 ASCII letters, digits and /_+=.@-
      def self.valid_secret_name?(name) = name.is_a?(String) && VALID_NAME.match?(name)

      # The cache's own client, for tests to stub.
      attr_reader :client

      # key_ring: supplies the key every fetched secret is encrypted under; owned by the caller.
      # client_options: for the cache's Aws::SecretsManager::Client (region, credentials, retries,
      # timeouts...); none for the SDK's defaults, which take the region and credentials from the
      # environment, shared config or an instance role. logger, miss_lifetime, clock: as
      # RemoteSecretCache's. Raises ArgumentError for a client that would print response bodies, not
      # verify the server's certificate, or use plain http off loopback.
      def initialize(key_ring, client_options = {}, logger: nil, miss_lifetime: DEFAULT_MISS_LIFETIME, clock: nil)
        super(key_ring, SecretNameMatching::EXACT, logger: logger, miss_lifetime: miss_lifetime, clock: clock)
        @client = CapturingClient.new(**client_options)
        check(@client.config)
      end

      protected

      def valid_name?(name) = self.class.valid_secret_name?(name)

      # The value reaches sink through SecretCapture; the parsed response holds it blanked.
      def fetch(name, sink)
        request = @client.build_request(:get_secret_value, secret_id: name)
        request.context[SecretCapture::SINK] = sink
        response = request.send_request
        # The value is already in the sink; raising discards it, since a fetch's values are kept only
        # once it returns. Names are exact in Secrets Manager, and this cache asks by name.
        return if response.name == name

        raise CryptographicError, LoggedNames.mismatch("Secrets Manager", name, response.name)
      rescue Aws::SecretsManager::Errors::ResourceNotFoundException
        nil
      rescue StandardError => e
        # The SDK's errors carry AWS's own message, which quotes the secret's ARN ("... on resource:
        # prod/db"). Same class and code, so callers still tell one refusal from another.
        LoggedNames.raise_withheld(e, name)
      end

      private

      def check(config)
        if config.http_wire_trace
          raise ArgumentError, "http_wire_trace would print every secret's value; turn it off for this client."
        end
        unless config.ssl_verify_peer
          raise ArgumentError, "ssl_verify_peer is off, so anyone between this client and AWS could read every " \
                               "secret; turn it on, and name a private CA with ssl_ca_bundle."
        end
        return if config.endpoint.scheme == "https" || loopback?(config.endpoint.hostname)

        raise ArgumentError, "The Secrets Manager endpoint must be https; http is allowed only on a loopback " \
                             "address (a local emulator), since every answer carries a secret."
      end

      def loopback?(host)
        host.casecmp?("localhost") || IPAddr.new(host).loopback?
      rescue IPAddr::Error
        false
      end

      # Takes the secret out of a GetSecretValue response before the SDK parses it (see
      # AwsSecretsManagerSecretCache). Acts only on a request whose context holds a SecretValueSink
      # under SINK; any other passes through.
      class SecretCapture < Seahorse::Client::Plugin
        SINK = :hkdfguard_secret_value_sink

        # The response body: a StringIO that wipes each chunk written to it once copied in.
        class WipingBody < StringIO
          def write(*chunks)
            super
          ensure
            chunks.each { |chunk| ArrayUtility.zero_memory(chunk) if chunk.is_a?(String) && !chunk.frozen? }
          end
        end

        # Below the parser and the error handler, so it sees each attempt's raw response.
        class Handler < Seahorse::Client::Handler
          def call(context)
            sink = context[SINK]
            return @handler.call(context) if sink.nil?

            # Sized for the largest body SecretJsonBody accepts, so it is never reallocated (leaving a
            # copy behind) while the response is written into it.
            body = String.new(capacity: SecretJsonBody::MAX_BODY_LENGTH, encoding: Encoding::BINARY)
            context.http_response.body = WipingBody.new(body)
            response = @handler.call(context)
            capture(context, body, sink) if context.http_response.status_code.between?(200, 299)
            returned = true
            response
          ensure
            # Wiped however the send unwinds: Timeout's default exception, Interrupt and Thread#kill
            # aren't StandardErrors, so the SDK doesn't turn them into a response.
            ArrayUtility.zero_memory(body) unless returned
          end

          private

          # An error answer is left for the SDK's error handling: it holds no secret.
          def capture(context, body, sink)
            redacted = SecretJsonBody.capture(body, sink, "SecretString", "SecretBinary")
            context.http_response.body = StringIO.new(redacted)
          ensure
            ArrayUtility.zero_memory(body)
          end
        end

        handler(Handler, step: :sign, priority: 0)
      end

      # The cache's client: Secrets Manager's, with SecretCapture added for it alone.
      class CapturingClient < Aws::SecretsManager::Client
        @identifier = :secretsmanager
        set_api(Aws::SecretsManager::ClientApi::API)
        add_plugin(SecretCapture)
      end
      private_constant :CapturingClient
    end
  end
end
