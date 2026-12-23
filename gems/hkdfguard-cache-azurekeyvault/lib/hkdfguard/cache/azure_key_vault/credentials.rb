# frozen_string_literal: true

require "json"
require "net/http"
require "open3"
require "time"
require "uri"

module HkdfGuard
  module Cache
    # A credential that couldn't get a token: the Azure CLI isn't installed or signed in, or no
    # managed identity endpoint answered.
    class AzureCredentialError < StandardError; end

    # The tokens a credential got, by scope, each until five minutes before it expires. Thread-safe;
    # one request at a time.
    class AzureTokenCache
      REFRESH_MARGIN = 300
      SCOPE = %r{\Ahttps://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~-]+)*/\.default\z}

      # clock: returns the time now (a Time); Time.now unless given.
      def initialize(clock = nil)
        @clock = clock || -> { Time.now }
        @tokens = {}
        @lock = Mutex.new
      end

      # The class and how many scopes have a token, never the tokens.
      def inspect = "#<#{self.class.name} #{@tokens.size} scopes>"
      alias to_s inspect

      # The token for scope, from the cache or from the block, which returns [token, expires_at]
      # (expires_at a Time). Raises ArgumentError for a scope that isn't "https://host[/path]/.default".
      def fetch(scope)
        raise ArgumentError, "'#{scope}' isn't a scope such as https://vault.azure.net/.default." unless scope?(scope)

        @lock.synchronize do
          token, expires_at = @tokens[scope]
          return token if token && @clock.call < expires_at - REFRESH_MARGIN

          token, expires_at = yield
          @tokens[scope] = [token, expires_at]
          token
        end
      end

      private

      def scope?(scope) = scope.is_a?(String) && SCOPE.match?(scope)
    end

    # Gets tokens from the Azure CLI the user signed in to (az login), with
    # "az account get-access-token --scope ...": for development and tests. Each scope's token is
    # cached until five minutes before it expires.
    class AzureCliCredential
      DEFAULT_TIMEOUT = 30
      TENANT = /\A[A-Za-z0-9.-]{1,256}\z/
      private_constant :TENANT

      # tenant_id: the tenant to get tokens from; the CLI's default unless given. timeout: seconds the
      # CLI may take. command: the CLI to run, as the start of its argument list ("az", or "az.cmd" on
      # Windows, unless given). clock: as AzureTokenCache's.
      def initialize(tenant_id: nil, timeout: DEFAULT_TIMEOUT, command: nil, clock: nil)
        raise ArgumentError, "'#{tenant_id}' isn't a tenant ID." unless tenant_id.nil? || TENANT.match?(tenant_id.to_s)
        unless timeout.is_a?(Numeric) && timeout.positive?
          raise ArgumentError,
                "The timeout must be more than zero seconds."
        end

        @tenant_id = tenant_id
        @timeout = timeout
        @command = Array(command || (Gem.win_platform? ? "az.cmd" : "az"))
        @tokens = AzureTokenCache.new(clock)
      end

      # A bearer token for scope. Raises AzureCredentialError when the CLI can't give one.
      def token(scope) = @tokens.fetch(scope) { request(scope) }

      # The class alone, never a token.
      def inspect = "#<#{self.class.name}>"
      alias to_s inspect

      private

      def request(scope)
        arguments = ["account", "get-access-token", "--output", "json", "--scope", scope]
        arguments += ["--tenant", @tenant_id] if @tenant_id
        output, errors, status = run(@command + arguments)
        raise AzureCredentialError, "az account get-access-token failed: #{errors.to_s.strip}" unless status.success?

        parse(output)
      end

      # Runs argv (no shell), giving up after the timeout.
      def run(argv)
        Open3.popen3(*argv) do |input, output, errors, waiter|
          input.close
          readers = [output, errors].map { |stream| Thread.new { stream.read rescue IOError } } # rubocop:disable Style/RescueModifier
          unless waiter.join(@timeout)
            Process.kill("KILL", waiter.pid)
            # The readers end once the pipes close; any child the CLI started that holds them open is
            # left to them, rather than waited for.
            readers.each { |reader| reader.join(1) }
            raise AzureCredentialError, "az account get-access-token took more than #{@timeout} seconds."
          end
          [readers[0].value, readers[1].value, waiter.value]
        end
      rescue SystemCallError => e
        raise AzureCredentialError, "The Azure CLI couldn't be run (#{e.message}); install it and run az login."
      end

      # The CLI gives expires_on (Unix seconds) from 2.54, only expiresOn (local time) before.
      def parse(output)
        answer = JSON.parse(output)
        token = answer["accessToken"]
        expires_at = if answer["expires_on"] then Time.at(Integer(answer["expires_on"]))
                     else Time.strptime(answer["expiresOn"].to_s, "%Y-%m-%d %H:%M:%S.%N")
                     end
        raise AzureCredentialError, "The Azure CLI gave no access token." unless token.is_a?(String) && !token.empty?

        [token, expires_at]
      rescue JSON::ParserError, ArgumentError, TypeError, NoMethodError, RangeError # RangeError: 1e400 is Infinity
        raise AzureCredentialError, "The Azure CLI's answer isn't an access token."
      end
    end

    # Gets tokens for the managed identity of the Azure host it runs on: from App Service's or
    # Functions' local endpoint (IDENTITY_ENDPOINT and IDENTITY_HEADER), else from the instance
    # metadata service (IMDS) of a virtual machine, scale set or AKS node. Each scope's token is
    # cached until five minutes before it expires. The endpoints are local to the host, so no proxy
    # is used.
    class ManagedIdentityCredential
      IMDS_ENDPOINT = "http://169.254.169.254/metadata/identity/oauth2/token"
      DEFAULT_TIMEOUT = 10

      # client_id: of a user-assigned identity; the system-assigned identity unless given. env: where
      # to find IDENTITY_ENDPOINT and IDENTITY_HEADER (ENV unless given), read once, here: only those two
      # are kept. imds_endpoint: IMDS's token address. timeout: seconds each step of a request may take.
      # clock: as AzureTokenCache's.
      def initialize(client_id: nil, env: ENV, imds_endpoint: IMDS_ENDPOINT, timeout: DEFAULT_TIMEOUT, clock: nil)
        @client_id = client_id
        @identity_endpoint = env["IDENTITY_ENDPOINT"]&.dup&.freeze
        @identity_header = env["IDENTITY_HEADER"]&.dup&.freeze
        @imds_endpoint = imds_endpoint
        @timeout = timeout
        @tokens = AzureTokenCache.new(clock)
      end

      # A bearer token for scope. Raises AzureCredentialError when the endpoint can't give one.
      def token(scope) = @tokens.fetch(scope) { request(scope.delete_suffix("/.default")) }

      # The class alone: never a token or the identity header.
      def inspect = "#<#{self.class.name}>"
      alias to_s inspect

      private

      def request(resource)
        endpoint, version, headers = endpoint_for
        uri = URI(endpoint)
        query = { "api-version" => version, "resource" => resource }
        query["client_id"] = @client_id if @client_id
        uri.query = URI.encode_www_form(query)
        parse(get(uri, headers))
      end

      # App Service's endpoint when its variables are set, else IMDS.
      def endpoint_for
        if @identity_endpoint && @identity_header
          return [@identity_endpoint, "2019-08-01", { "X-IDENTITY-HEADER" => @identity_header }]
        end

        [@imds_endpoint, "2018-02-01", { "Metadata" => "true" }]
      end

      def get(uri, headers)
        http = Net::HTTP.new(uri.hostname, uri.port, nil)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = http.read_timeout = http.write_timeout = @timeout
        http.max_retries = 0
        response = http.request(Net::HTTP::Get.new(uri, headers))
        return response.body if response.code == "200"

        raise AzureCredentialError, "The managed identity endpoint refused a token: #{response.code} " \
                                    "#{response.message} #{response.body.to_s[0, 512]}".strip
      rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError, Net::ProtocolError => e
        raise AzureCredentialError, "No managed identity endpoint answered (#{e.message})."
      end

      # expires_on is Unix seconds, as a string from both endpoints.
      def parse(body)
        answer = JSON.parse(body)
        token = answer["access_token"]
        raise AzureCredentialError, "The managed identity endpoint gave no access token." unless token.is_a?(String)

        [token, Time.at(Integer(answer["expires_on"].to_s, 10))]
      rescue JSON::ParserError, ArgumentError, TypeError, NoMethodError
        raise AzureCredentialError, "The managed identity endpoint's answer isn't an access token."
      end
    end
  end
end
