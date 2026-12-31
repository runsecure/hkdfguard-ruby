# frozen_string_literal: true

require "json"
require "net/http"
require "openssl"
require "uri"

module HkdfGuard
  module Cache
    # A remote secret store's refusal, or a failure to reach it: status_code is the HTTP status (nil
    # when there was no answer) and error_code the store's own code for the error, when its answer
    # named one.
    class RemoteSecretStoreError < StandardError
      attr_reader :status_code, :error_code

      def initialize(message = nil, status_code: nil, error_code: nil)
        super(message)
        @status_code = status_code
        @error_code = error_code
      end

      # The error for a refusal: store (as "Key Vault") refused what (as "secret 'x'"), with the
      # status, and the code and message of the {"error": {...}} object the body holds, if any. Google
      # names the error by "status" and Azure by "code". name, when given, is withheld from the
      # store's message unless sensitive logging is on (see LoggedNames). What the store sent is put on
      # one line, so it can't forge another where the message is logged.
      def self.refusal(store, what, response, name: nil)
        error = error_object(response.body)
        code = (error["status"] || error["code"])&.to_s
        detail = LoggedNames.withhold([code, error["message"]].compact.join(": "), name)
        detail = Diagnostics::LogText.single_line(detail)
        reason = Diagnostics::LogText.single_line(response.reason)
        message = "#{store} refused #{what}: #{response.status} #{reason}".rstrip
        new(detail.empty? ? "#{message}." : "#{message} (#{detail}).", status_code: response.status, error_code: code)
      end

      def self.error_object(body)
        error = JSON.parse(body.to_s.byteslice(0, 64 * 1024).scrub, max_nesting: 8)
        error.is_a?(Hash) && error["error"].is_a?(Hash) ? error["error"] : {}
      rescue JSON::ParserError, EncodingError
        {}
      end
      private_class_method :error_object
    end

    # GETs from a secret store's REST API over HTTPS, for the caches that read one without an SDK
    # (Azure Key Vault, Google Secret Manager). TLS 1.2 or later, with the server's certificate and
    # host name verified against cert_store (OpenSSL's default trust unless given); the proxy, if any,
    # from the environment; one connection per request; no redirect followed - a 3xx is just an
    # answer. The response body is read into a buffer the caller wipes: each chunk Net::HTTP hands
    # over is copied in and wiped, and a buffer outgrown is wiped as it is replaced. What can't be
    # wiped is below that: Net::HTTP's and OpenSSL's own buffers.
    #
    # A transient failure - no answer, or 408, 429, 500, 502, 503 or 504 - is retried up to retries
    # times, waiting retry_delay seconds doubled each time (at most 60), or what a Retry-After of
    # seconds asks for (at most 60), as the Azure SDK's default retry policy does.
    class HttpsReader
      # What the store answered: status (Integer), reason, headers (lower-case names to values) and
      # body (a binary String the caller wipes).
      Response = Struct.new(:status, :reason, :headers, :body)

      DEFAULT_TIMEOUT = 30
      MAX_TIMEOUT = 3600
      DEFAULT_RETRIES = 3
      DEFAULT_RETRY_DELAY = 0.8
      MAX_RETRY_DELAY = 60
      TRANSIENT_STATUSES = [408, 429, 500, 502, 503, 504].freeze
      FAILURES = [SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, Timeout::Error, Net::ProtocolError,
                  Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError].freeze
      CLOCK = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      private_constant :FAILURES, :CLOCK

      attr_reader :base, :timeout, :retries, :retry_delay

      # base: the store's https address (scheme, host and port; a path is ignored). timeout: seconds
      # one attempt may take, start to end: connecting (through a proxy too), TLS, writing, and reading
      # the whole answer. cert_store: an OpenSSL::X509::Store to verify the server against, nil for OpenSSL's
      # default trust. user_agent: sent with every request. retries, retry_delay: for transient
      # failures (see HttpsReader); sleeper: called with the seconds to wait, Kernel#sleep unless given.
      # clock: monotonic seconds, for tests.
      # Raises ArgumentError for an address that isn't https, or holds user info, a query or a
      # fragment, or for a timeout, retries or retry_delay out of range.
      def initialize(base, timeout: DEFAULT_TIMEOUT, cert_store: nil, user_agent: nil, retries: DEFAULT_RETRIES,
                     retry_delay: DEFAULT_RETRY_DELAY, sleeper: nil, clock: CLOCK)
        @base = parse(base)
        unless timeout.is_a?(Numeric) && timeout.positive? && timeout <= MAX_TIMEOUT
          raise ArgumentError, "The timeout must be more than zero and at most #{MAX_TIMEOUT} seconds."
        end
        unless retries.is_a?(Integer) && retries.between?(
          0, 10
        )
          raise ArgumentError,
                "retries must be an Integer from 0 to 10."
        end
        unless retry_delay.is_a?(Numeric) && retry_delay >= 0 && retry_delay <= MAX_RETRY_DELAY
          raise ArgumentError, "retry_delay must be from 0 to #{MAX_RETRY_DELAY} seconds."
        end

        @timeout = timeout
        @cert_store = cert_store || OpenSSL::X509::Store.new.tap(&:set_default_paths)
        @user_agent = user_agent
        @retries = retries
        @retry_delay = retry_delay
        @sleeper = sleeper || ->(seconds) { sleep(seconds) }
        @clock = clock
      end

      # Sends GET path (an absolute path, escaped, with any query) with headers (names to values), and
      # reads the answer, whatever its status once transient failures have been retried. Raises
      # InvalidDataError for a body longer than read_limit bytes, and RemoteSecretStoreError (no
      # status) when the store couldn't be reached or the exchange failed or took too long on the
      # last attempt.
      def get(path, headers, read_limit:)
        attempt = 0
        loop do
          response = begin
            get_once(path, headers, read_limit)
          rescue RemoteSecretStoreError
            raise if attempt >= @retries
          end
          return response if response && (attempt >= @retries || !TRANSIENT_STATUSES.include?(response.status))

          wait(attempt, response)
          attempt += 1
        end
      end

      private

      # Waits before the next attempt; a retried answer's body is wiped (it may be anything).
      def wait(attempt, response)
        delay = [@retry_delay * (2**attempt), MAX_RETRY_DELAY].min
        if response
          after = Integer(response.headers["retry-after"].to_s, 10, exception: false)
          delay = [after, MAX_RETRY_DELAY].min if after && after >= 0
          ArrayUtility.zero_memory(response.body)
        end
        @sleeper.call(delay)
      end

      def get_once(path, headers, read_limit)
        request = Net::HTTP::Get.new(path)
        headers.each { |name, value| request[name] = value }
        request["accept-encoding"] = "identity"
        request["user-agent"] = @user_agent if @user_agent
        exchange(connection, request, read_limit)
      rescue *FAILURES => e
        # The path holds the secret's name, so it is left out unless sensitive logging is on.
        shown = LoggedNames.shown? ? path.split("?", 2).first : ""
        raise RemoteSecretStoreError, "GET https://#{@base.host}#{shown} failed: #{e.message}"
      end

      def parse(base)
        uri = base.is_a?(URI::Generic) ? base : URI(base.to_s)
        return uri if uri.is_a?(URI::HTTPS) && !uri.host.to_s.empty? && [uri.userinfo, uri.query, uri.fragment].none?

        raise ArgumentError, "#{shown(uri)} isn't an https address without user info, a query or a fragment."
      rescue URI::InvalidURIError
        # Not quoted: what couldn't be parsed may still hold credentials.
        raise ArgumentError, "The store's address isn't an https address without user info, a query or a fragment.",
              cause: nil
      end

      # uri quoted without its user info, query and fragment, which may hold credentials.
      def shown(uri)
        return "'#{uri}'" unless uri.userinfo || uri.query || uri.fragment

        bare = uri.dup
        bare.user = nil
        bare.query = nil
        bare.fragment = nil
        "'#{bare}' (its user info, query and fragment not shown)"
      end

      # The whole exchange within the timeout - connecting (a proxy's reply to CONNECT included), the
      # head, the body - with the head and every later line capped (LimitedHttp). An answer finished
      # after the watchdog fired is discarded, wiped, as a timeout: Net::HTTP takes a cut connection
      # for the end of what it was reading.
      def exchange(http, request, read_limit)
        watchdog = LimitedHttp::Watchdog.new(http, @clock.call + @timeout, @clock)
        begin
          http.start do
            http.head_budget = LimitedHttp::MAX_HEAD_BYTES
            http.request(request) do |response|
              http.head_budget = nil
              answer = read(response, read_limit)
              watchdog.stop
              ArrayUtility.zero_memory(answer.body) if watchdog.fired?
              return answer unless watchdog.fired?
            end
          end
        rescue StandardError
          raise unless watchdog.fired?
        ensure
          watchdog.stop
        end
        raise Timeout::Error, "the exchange took more than #{@timeout} seconds"
      end

      def connection
        http = LimitedHttp.new(@base.hostname, @base.port)
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.verify_hostname = true
        http.cert_store = @cert_store
        http.min_version = OpenSSL::SSL::TLS1_2_VERSION
        http.open_timeout = http.ssl_timeout = http.read_timeout = http.write_timeout = @timeout
        http.max_retries = 0
        http
      end

      def read(response, read_limit)
        declared = Integer(response["content-length"].to_s, 10, exception: false)
        too_long(read_limit) if declared && declared > read_limit
        capacity = [declared || (16 * 1024), read_limit].min
        body = String.new(capacity: capacity, encoding: Encoding::BINARY)
        response.read_body do |chunk|
          body, capacity = append(body, capacity, chunk, read_limit)
        end
        answer = Response.new(response.code.to_i, response.message.to_s,
                              response.to_hash.transform_values { |v| v.join(", ") }, body)
      ensure
        # Wiped however the read unwinds: Timeout's default exception and Thread#kill aren't
        # StandardErrors.
        ArrayUtility.zero_memory(body) if body && answer.nil?
      end

      # Appends chunk (then wiped) to body, in place while it fits in capacity, else in a buffer twice
      # as large (the old one wiped); returns the buffer and its capacity.
      def append(body, capacity, chunk, read_limit)
        if body.bytesize + chunk.bytesize > read_limit
          ArrayUtility.zero_memory(chunk)
          too_long(read_limit)
        end
        if body.bytesize + chunk.bytesize > capacity
          capacity = (capacity * 2).clamp(body.bytesize + chunk.bytesize, read_limit)
          grown = String.new(capacity: capacity, encoding: Encoding::BINARY) << body
          ArrayUtility.zero_memory(body)
          body = grown
        end
        # Not chunk.b: that shares chunk's buffer, so the wipe below would zero only a copy. Net::HTTP
        # hands over binary chunks; a chunk in another encoding is relabelled in place.
        body << (chunk.encoding == Encoding::BINARY ? chunk : chunk.force_encoding(Encoding::BINARY))
        ArrayUtility.zero_memory(chunk)
        [body, capacity]
      end

      def too_long(read_limit)
        raise InvalidDataError, "The response body is longer than #{read_limit} bytes."
      end
    end
  end
end
