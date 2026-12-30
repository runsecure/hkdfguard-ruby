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
    # cached until five minutes before it expires. The CLI is named by its absolute path and never looked
    # up in PATH: whoever can add a folder there, or write to one listed before the CLI's, could have
    # this process run a program of theirs. (The CLI is a script, and finds its own tools through PATH.)
    class AzureCliCredential
      DEFAULT_TIMEOUT = 30
      # The most characters of the CLI's error output an error quotes.
      MAX_SHOWN = 1024
      TENANT = /\A[A-Za-z0-9.-]{1,256}\z/
      private_constant :TENANT, :MAX_SHOWN

      # command: the CLI's absolute path ("/usr/bin/az", or "C:/.../wbin/az.cmd" on Windows), or the
      # start of its argument list, beginning with one. tenant_id: the tenant to get tokens from; the
      # CLI's default unless given. timeout: seconds the CLI may take. clock: as AzureTokenCache's.
      def initialize(command:, tenant_id: nil, timeout: DEFAULT_TIMEOUT, clock: nil)
        command = Array(command)
        unless command.any? && command.all?(String) && File.absolute_path?(command.first)
          raise ArgumentError, "The Azure CLI must be given by its absolute path, such as /usr/bin/az: it is never " \
                               "looked up in PATH."
        end
        raise ArgumentError, "'#{tenant_id}' isn't a tenant ID." unless tenant_id.nil? || TENANT.match?(tenant_id.to_s)
        unless timeout.is_a?(Numeric) && timeout.positive?
          raise ArgumentError,
                "The timeout must be more than zero seconds."
        end

        @tenant_id = tenant_id
        @timeout = timeout
        @command = command.map { |argument| argument.dup.freeze }.freeze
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
        unless status.success?
          shown = Diagnostics::LogText.single_line(errors.b.strip)[0, MAX_SHOWN]
          raise AzureCredentialError, "az account get-access-token failed: #{shown}"
        end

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
      # The most bytes of an answer read; a token's is a few kilobytes.
      MAX_BODY_BYTES = 64 * 1024

      # client_id: of a user-assigned identity; the system-assigned identity unless given. env: where
      # to find IDENTITY_ENDPOINT and IDENTITY_HEADER (ENV unless given), read once, here: only those two
      # are kept. imds_endpoint: IMDS's token address. timeout: seconds a request may take, start to end.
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

      # The body of the endpoint's 200, with the head, the body and the whole exchange limited: any
      # process on the host may be what answers there. What it says is quoted on one line.
      def get(uri, headers)
        http = LimitedHttp.new(uri.hostname, uri.port, nil)
        http.use_ssl = uri.scheme == "https"
        http.open_timeout = http.read_timeout = http.write_timeout = @timeout
        http.max_retries = 0
        # A body cut short of its Content-Length is a failure, not an answer.
        http.ignore_eof = false
        response, body = exchange(http, Net::HTTP::Get.new(uri, headers))
        return body if response.code == "200"

        refusal = Diagnostics::LogText.single_line("#{response.code} #{response.message} ".b << body.byteslice(0, 512))
        raise AzureCredentialError, "The managed identity endpoint refused a token: #{refusal}".strip
      rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError, Net::ProtocolError,
             Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError => e
        raise AzureCredentialError,
              "No managed identity endpoint answered (#{Diagnostics::LogText.single_line(e.message)})."
      end

      # [response, body], within the timeout; an answer finished after it is discarded.
      def exchange(http, request)
        clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        watchdog = LimitedHttp::Watchdog.new(http, clock.call + @timeout, clock)
        body = String.new(encoding: Encoding::BINARY)
        begin
          response = http.start do
            http.head_budget = LimitedHttp::MAX_HEAD_BYTES
            http.request(request) do |answer|
              http.head_budget = nil
              answer.read_body { |chunk| append(body, chunk) }
            end
          end
        rescue IOError, SystemCallError, OpenSSL::SSL::SSLError, Timeout::Error
          raise unless watchdog.fired?
        ensure
          watchdog.stop
        end
        raise Timeout::Error, "it took more than #{@timeout} seconds" if watchdog.fired?

        [response, body]
      end

      def append(body, chunk)
        body << chunk.b
        return if body.bytesize <= MAX_BODY_BYTES

        raise AzureCredentialError, "The managed identity endpoint's answer is longer than #{MAX_BODY_BYTES} bytes."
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
