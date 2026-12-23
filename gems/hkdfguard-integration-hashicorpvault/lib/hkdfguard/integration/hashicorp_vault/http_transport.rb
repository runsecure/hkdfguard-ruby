# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Sends requests to Vault over Net::HTTP the way every HkdfGuard request goes: TLS 1.2 or later
      # with the TLS settings given, no redirects followed, no proxy for a loopback address (where plain
      # http is allowed, and a proxy would be handed the token), Net::HTTP's own retries off, no
      # compression, one connection per request, and the whole exchange bounded by a timeout. A unix
      # socket stands in for TCP when one is given (a Vault Agent's listener).
      #
      # The request head is written by this class, not Net::HTTP: the token goes straight into the one
      # buffer the head is sent from, never into a header Hash (which keeps copies), and that buffer is
      # wiped once it has been written; and a header with several values is sent as several lines, as
      # Go sends X-Vault-Index, rather than joined with commas. The response body is read into a buffer
      # the caller owns and wipes, grown by copying and wiping the old one; each chunk Net::HTTP hands
      # over is wiped once copied. What can't be wiped is below Net::HTTP: the socket's and OpenSSL's own
      # buffers, which also see the token.
      class HttpTransport
        # What Vault answered: status (Integer), reason, headers (lower-case names to values, several
        # joined with ", "), body (a binary String the caller wipes), and whether more than read_limit
        # bytes were sent, of which read_limit + 1 were read.
        Response = Struct.new(:status, :reason, :headers, :body, :truncated, keyword_init: true) do
          def success? = status.between?(200, 299)
          def [](name) = headers[name.downcase]

          # The Content-Length Vault declared, or nil.
          def content_length = headers["content-length"]&.then { |length| Integer(length, 10, exception: false) }
        end

        # How long connecting may take at most, within a request's timeout.
        DEFAULT_CONNECT_TIMEOUT = 30
        # The most bytes the status line and headers may take. Net::HTTP sets no limit of its own.
        MAX_HEAD_BYTES = 64 * 1024

        # Writes the request head - each value of a header on a line of its own, and X-Vault-Token from a
        # SecretBuffer when there is one - and wipes it once it has gone.
        module Head
          attr_writer :vault_token

          def write_header(sock, ver, path)
            # path is a URI's request_uri, which holds no CR or LF; names and values are checked as set.
            fields = "#{@method} #{path} HTTP/#{ver}\r\n"
            each_capitalized_name { |name| get_fields(name).each { |value| fields << "#{name}: #{value}\r\n" } }
            size = fields.bytesize + (@vault_token&.bytesize || 0) + 21
            head = String.new(capacity: size, encoding: Encoding::BINARY)
            begin
              head << fields
              if @vault_token
                head << "X-Vault-Token: "
                @vault_token.with_bytes { |token| head << token }
                head << "\r\n"
              end
              head << "\r\n"
              sock.write(head)
            ensure
              ArrayUtility.zero_memory(head)
            end
          end
        end
        private_constant :Head

        # Limits what the response head reads, while head_budget is set: the status line and headers
        # together may take at most that many bytes, a single endless line included. Each line read is
        # taken off the budget, and the buffer may never hold more than is left of it.
        module HeadLimit
          attr_accessor :head_budget

          def readuntil(terminator, ignore_eof = false) # rubocop:disable Style/OptionalBooleanParameter -- Net's signature
            line = super
            @head_budget -= line.bytesize if @head_budget
            line
          end

          private

          def rbuf_fill
            super
            return unless @head_budget && rbuf_size > @head_budget

            raise Net::HTTPBadResponse, "the response's status line and headers are longer than #{MAX_HEAD_BYTES} bytes"
          end
        end
        private_constant :HeadLimit

        # Net::HTTP with the response head capped (HeadLimit), and a way for another thread to cut the
        # connection short.
        class LimitedHttp < Net::HTTP
          # Limits the next response head to bytes; nil once the head has been read.
          def head_budget=(bytes)
            @socket.head_budget = bytes
          end

          # Shuts the connection down, so a read or write blocked on it returns at once. Safe from
          # another thread: the socket isn't closed under the reader, only shut down.
          def cut!
            @socket.io.to_io.shutdown(Socket::SHUT_RDWR)
          rescue IOError, SystemCallError
            nil
          end

          private

          def on_connect
            super
            @socket.extend(HeadLimit)
          end
        end
        private_constant :LimitedHttp

        # Cuts http's connection when deadline (on clock) passes, unless stopped first: Net::HTTP's own
        # read timeout is per read, so a response trickling in byte by byte would otherwise outlast it.
        # Without a deadline it never fires.
        class Watchdog
          def initialize(http, deadline, clock)
            @lock = Mutex.new
            @stopped = ConditionVariable.new
            @state = :watching
            @thread = deadline && Thread.new { http.cut! if expired?(deadline, clock) }
          end

          def fired? = @lock.synchronize { @state == :fired }

          # Stops watching: after this, it has either fired already or never will. Called again, does nothing.
          def stop
            @lock.synchronize do
              @state = :stopped if @state == :watching
              @stopped.signal
            end
            @thread&.join
          end

          private

          # Waits until deadline or stop; true, having marked itself fired, if deadline came first.
          def expired?(deadline, clock)
            @lock.synchronize do
              until @state == :stopped || (left = deadline - clock.call) <= 0
                @stopped.wait(@lock, left)
              end
              return false if @state == :stopped

              @state = :fired
              true
            end
          end
        end
        private_constant :Watchdog

        # Net::HTTP over a unix socket: requests name localhost, as vault-client-go's do.
        class UnixHttp < LimitedHttp
          attr_writer :socket_path

          private

          def connect
            io = UNIXSocket.new(@socket_path)
            @socket = Net::BufferedIO.new(io, read_timeout: @read_timeout, write_timeout: @write_timeout,
                                              continue_timeout: @continue_timeout, debug_output: @debug_output)
            @last_communicated = nil
            on_connect
          end
        end
        private_constant :UnixHttp

        # base: a URI relative targets go after. tls: VaultTlsOptions, nil or empty for OpenSSL's default
        # trust and no client certificate; read now. logger: warned when tls turns certificate
        # verification off. unix_socket: a socket path to connect to instead of base's host. clock is
        # for tests.
        def initialize(base, tls: nil, logger: nil, connect_timeout: DEFAULT_CONNECT_TIMEOUT, user_agent: nil,
                       unix_socket: nil, clock: nil)
          raise ArgumentError, "The base address must be a URI." unless base.is_a?(URI::Generic)

          @base = base
          @tls = tls.nil? || tls.empty? ? TlsSettings.new : tls.settings(logger)
          @connect_timeout = connect_timeout
          @user_agent = user_agent || VaultUserAgent.value
          @unix_socket = unix_socket
          @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
          @loopback = {}
          @loopback_lock = Mutex.new
        end

        attr_reader :base, :tls

        # The URI a target (a path with any query, after base; or an absolute URI) is sent to. Raises
        # ArgumentError for one that isn't a URI.
        def target_uri(target)
          return target if target.is_a?(URI::Generic)

          URI.parse("#{@base}#{target}")
        rescue URI::InvalidURIError
          raise ArgumentError, "The request target isn't a URI path.", cause: nil
        end

        # Sends one request and reads Vault's answer within timeout seconds (nil for no limit): method
        # (an upper-case String), target (as target_uri takes it), headers (names to a String or an
        # Array of them), body (a String, sent as it is; the caller wipes it), token (a SecretBuffer the
        # caller closes, or nil), and read_limit, the most body bytes wanted. Raises HttpRequestError (no
        # status) when Vault couldn't be reached or the exchange failed, VaultTimeoutError once timeout
        # has passed.
        def request(method, target, timeout:, read_limit:, headers: {}, body: nil, token: nil)
          uri = target_uri(target)
          deadline = timeout && (@clock.call + timeout)
          request = build(method, uri, headers, body, token)
          http = connection(uri, deadline)
          http.start { exchange(http, request, deadline, read_limit) }
        rescue Timeout::Error
          raise VaultTimeoutError, "Vault request #{method} #{uri.path} timed out after #{GoDuration.format(timeout)}."
        rescue SystemCallError, SocketError, OpenSSL::SSL::SSLError, Net::ProtocolError, Net::HTTPBadResponse,
               Net::HTTPHeaderSyntaxError, IOError => e
          raise HttpRequestError, "Vault request #{method} #{uri.path} failed: #{e.message}"
        end

        private

        def build(method, uri, headers, body, token)
          request = Net::HTTPGenericRequest.new(method, !body.nil?, method != "HEAD", uri.request_uri,
                                                "accept-encoding" => "identity", "user-agent" => @user_agent,
                                                "connection" => "close")
          headers.each do |name, values|
            request.delete(name)
            Array(values).each { |value| request.add_field(name, value) }
          end
          request.body = body unless body.nil?
          request.extend(Head)
          request.vault_token = token
          request
        end

        # A Net::HTTP for uri, its timeouts within deadline, going direct to a loopback address or unix
        # socket, and through the environment's proxy (http_proxy, https_proxy, no_proxy) to anything else.
        def connection(uri, deadline)
          remaining = remaining(deadline)
          http = if @unix_socket then UnixHttp.new("localhost", 80, nil).tap { |unix| unix.socket_path = @unix_socket }
                 elsif loopback?(uri) then LimitedHttp.new(uri.hostname, uri.port, nil)
                 else LimitedHttp.new(uri.hostname, uri.port)
                 end
          http.max_retries = 0
          # A body cut short of its Content-Length is a failure, not an answer.
          http.ignore_eof = false
          http.open_timeout = remaining ? [@connect_timeout, remaining].min : @connect_timeout
          http.read_timeout = http.write_timeout = http.ssl_timeout = remaining
          if uri.scheme == "https"
            http.use_ssl = true
            @tls.apply(http)
          end
          http
        end

        def loopback?(uri)
          key = [uri.scheme, uri.hostname]
          @loopback_lock.synchronize do
            @loopback.fetch(key) { @loopback[key] = VaultHttp.loopback?(uri) }
          end
        end

        # Writes the request and reads the answer, the whole exchange within deadline: a watchdog cuts the
        # connection when it passes, however slowly the answer arrives. Net::HTTP takes a connection cut
        # while it reads headers for their end, so whatever was read after the watchdog fired, however
        # complete it looks, is discarded (and wiped) as a timeout.
        def exchange(http, request, deadline, read_limit)
          http.write_timeout = http.read_timeout = remaining(deadline)
          http.head_budget = MAX_HEAD_BYTES
          watchdog = Watchdog.new(http, deadline, @clock)
          begin
            http.request(request) do |response|
              http.head_budget = nil
              answer = read(http, response, deadline, read_limit)
              watchdog.stop
              if watchdog.fired?
                ArrayUtility.zero_memory(answer.body)
                raise VaultTimeoutError, "the time ran out"
              end
              return answer
            end
          rescue StandardError
            raise VaultTimeoutError, "the time ran out" if watchdog.fired?

            raise
          ensure
            watchdog.stop
          end
        end

        # The body, read off the connection into a buffer that grows by doubling, stopping one byte past
        # read_limit; the connection is dropped then, never drained.
        def read(http, response, deadline, read_limit)
          capacity = (response.content_length || (16 * 1024)).clamp(1, read_limit + 1)
          body = String.new(capacity: capacity, encoding: Encoding::BINARY)
          truncated = false
          begin
            catch(:limit) do
              response.read_body do |chunk|
                wanted = read_limit + 1 - body.bytesize
                # The chunk itself when it fits: a byteslice covering all of it would share its
                # buffer, so wiping both would leave that buffer. A shorter head slice copies.
                bytes = chunk.bytesize <= wanted ? chunk : chunk.byteslice(0, wanted)
                body, capacity = append(body, capacity, bytes, read_limit + 1)
                ArrayUtility.zero_memory(chunk)
                if body.bytesize > read_limit
                  truncated = true
                  throw :limit
                end
                http.read_timeout = remaining(deadline)
              end
            end
          rescue Exception # rubocop:disable Lint/RescueException
            ArrayUtility.zero_memory(body)
            raise
          end
          finish(response, body, truncated)
        end

        def append(body, capacity, bytes, most)
          if body.bytesize + bytes.bytesize > capacity
            capacity = [capacity * 2, body.bytesize + bytes.bytesize].max.clamp(..most)
            grown = String.new(capacity: capacity, encoding: Encoding::BINARY)
            grown << body
            ArrayUtility.zero_memory(body)
            body = grown
          end
          body << bytes
          [body, capacity]
        ensure
          ArrayUtility.zero_memory(bytes)
        end

        def finish(response, body, truncated)
          headers = {}
          response.each_header { |name, value| headers[name] = value }
          Response.new(status: response.code.to_i, reason: response.message.to_s, headers: headers, body: body,
                       truncated: truncated)
        end

        # Seconds left before deadline; nil without one. Raises VaultTimeoutError once it has passed.
        def remaining(deadline)
          return nil if deadline.nil?

          left = deadline - @clock.call
          raise VaultTimeoutError, "the time ran out" unless left.positive?

          left
        end
      end
    end
  end
end
