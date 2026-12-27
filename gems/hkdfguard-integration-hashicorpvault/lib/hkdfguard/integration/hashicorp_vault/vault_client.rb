# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # A HashiCorp Vault client (vault-client-go's Client) that holds tokens only encrypted: every
      # token it is given or that Vault returns is protected by its token protector
      # (key_ring.create_protector(TOKEN_PURPOSE)), and decrypted only into the head of the request that
      # carries it, wiped once sent (see HttpTransport). Generic methods (read, write, list, delete,
      # unwrap) reach any path; the generated methods (auth, identity, secrets, system) reach the
      # endpoints generator.json selects.
      #
      # Every request goes to /v1/ under the address - https, or http on loopback (or with
      # allow_unencrypted_http) - with the client's token, namespace, MFA credentials, response
      # wrapping, custom headers and callbacks, merged with the request's VaultRequestOptions. A request
      # is retried as VaultRetryOptions says, waits on a rate limiter if there is one, follows one
      # redirect only when follow_redirects is set (and never to http from https), and is bounded as a
      # whole by request_timeout. An answer outside 200-299 (and 304) is a VaultResponseError carrying
      # Vault's errors; a redirect not followed is a VaultRedirectError. Thread-safe; #clone shares the
      # connection settings and copies everything else.
      class VaultClient
        # The purpose to create the token protector with, so a token protected for the client can't be
        # decrypted as anything else, nor anything else as it.
        TOKEN_PURPOSE = "HkdfGuard.Integration.HashiCorpVault.Token"
        HEALTH_PATH = "/v1/sys/health"
        REDIRECTS = [301, 302, 307, 308].freeze
        UNRESERVED = /[^A-Za-z0-9\-._~]/n
        PATH_CHARACTERS = %r{[^/A-Za-z0-9\-._~!$&'()*+,;=:@]}n
        OTHER_HOST = "the redirect goes to another host than Vault's address, and redirect_hosts doesn't list it"
        private_constant :HEALTH_PATH, :REDIRECTS, :UNRESERVED, :PATH_CHARACTERS, :OTHER_HOST

        # A request as callbacks see it: method, uri, and headers (lower-case names to Arrays of values),
        # which a request callback may add to.
        class Request
          attr_reader :method, :uri, :headers

          def initialize(method, uri, headers)
            @method = method
            @uri = uri
            @headers = headers
          end

          # The first value of header name, or nil.
          def [](name) = headers[name.downcase]&.first

          # Adds a value to header name, after any it has.
          def add_header(name, value)
            (headers[name.downcase] ||= []) << value
            self
          end
        end

        attr_reader :token_protector

        # token_protector: key_ring.create_protector(TOKEN_PURPOSE). options: VaultClientOptions, copied;
        # nil for the defaults. logger: retries (event 1), redirects (event 2) and TLS verification turned
        # off (event 3). sleeper and clock are for tests. Raises ArgumentError for an address or setting
        # that can't be used, or TLS options that can't be read.
        def initialize(token_protector, options = nil, logger: nil, sleeper: Kernel.method(:sleep), clock: nil)
          raise ArgumentError, "A token protector is required." if token_protector.nil?

          options = (options || VaultClientOptions.new).dup
          options.check_switches
          base, socket = self.class.send(:base_address, options)
          self.class.send(:check, options)
          @options = options
          @redirect_origins = [VaultClientOptions.origin(URI(base))] + options.redirect_origins
          @token_protector = token_protector
          @logger = logger
          @sleeper = sleeper
          @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
          @transport = HttpTransport.new(URI(base), tls: options.tls, logger: logger, unix_socket: socket,
                                                    clock: @clock)
          @check_retry = options.retry_options.check_retry || VaultRetryOptions.method(:default_retry_policy)
          @backoff = options.retry_options.backoff || VaultRetryOptions.method(:linear_jitter_backoff)
          @replication_states = options.enforce_read_your_writes_consistency ? ReplicationStateCache.new : nil
          namespace = options.namespace.nil? || options.namespace.empty? ? nil : options.namespace
          @modifiers = RequestModifiers.new(user_agent: VaultUserAgent.value, token: options.token,
                                            namespace: namespace)
          @lock = Mutex.new
        end

        # A copy of the options the client was made with.
        def options = @options.dup

        # The same connection settings; a copy of the token, namespace and other settings, and of the
        # replication states seen, which each changes on its own from here.
        def initialize_copy(source)
          super
          @lock = Mutex.new
          @modifiers = source.send(:modifiers)
          @replication_states = @replication_states&.clone
        end

        # token (wiped) protected by the client's token protector, for #token= or a request's options.
        # With a ring that retires keys, call keep_current on the result, or it stops decrypting when
        # the key it was protected under retires.
        def protect_token(token) = StaticVaultToken.protect(@token_protector, token)

        # The token every request is made with: a VaultTokenProvider, or a token (wiped), protected now.
        def token=(token)
          provider = token.is_a?(String) || token.is_a?(SecretBuffer) ? protect_token(token) : token
          raise ArgumentError, "A token provider is required." if provider.nil?

          update { |m| m.with(token: provider) }
        end

        def clear_token = update { |m| m.with(token: nil) }

        # The namespace every request is made in; "" for the root.
        def namespace=(namespace)
          raise ArgumentError, "A namespace is required." if namespace.nil?

          RequestModifiers.check_namespace(namespace) unless namespace.empty?
          update { |m| m.with(namespace: namespace.empty? ? nil : namespace.dup) }
        end

        def clear_namespace = update { |m| m.with(namespace: nil) }

        # Sent as X-Vault-MFA, one header each.
        def mfa_credentials=(credentials)
          copy = Array(credentials).map(&:dup)
          RequestModifiers.validate_mfa_credentials(copy)
          update { |m| m.with(mfa_credentials: copy) }
        end

        def clear_mfa_credentials = update { |m| m.with(mfa_credentials: []) }

        # Asks Vault to wrap every response for ttl seconds (X-Vault-Wrap-TTL); 0 for none.
        def response_wrapping_ttl=(ttl)
          raise ArgumentError, "The wrapping TTL must not be negative." unless ttl.is_a?(Numeric) && ttl >= 0

          update { |m| m.with(response_wrapping_ttl: ttl) }
        end

        def clear_response_wrapping = update { |m| m.with(response_wrapping_ttl: 0) }

        # Headers every request carries: names to a String or an Array of them, none X-Vault-*.
        def custom_headers=(headers)
          raise ArgumentError, "Headers are required." if headers.nil?

          validated = RequestModifiers.validate_custom_headers(headers)
          update { |m| m.with(custom_headers: validated) }
        end

        def clear_custom_headers = update { |m| m.with(custom_headers: {}) }

        # Called with each Request before it is sent.
        def request_callbacks=(callbacks)
          update { |m| m.with(request_callbacks: Array(callbacks).dup) }
        end

        def clear_request_callbacks = update { |m| m.with(request_callbacks: []) }

        # Called with each Request and the HttpTransport::Response it got.
        def response_callbacks=(callbacks)
          update { |m| m.with(response_callbacks: Array(callbacks).dup) }
        end

        def clear_response_callbacks = update { |m| m.with(response_callbacks: []) }

        # A ReplicationForwardingMode.
        def replication_forwarding_mode=(mode)
          raise ArgumentError, "Not a forwarding mode." unless ReplicationForwardingMode::ALL.include?(mode)

          update { |m| m.with(replication_forwarding_mode: mode) }
        end

        def clear_replication_forwarding_mode
          update { |m| m.with(replication_forwarding_mode: ReplicationForwardingMode::NONE) }
        end

        # Whether error, or an error it was caused by, is Vault's answer with status.
        def self.error_status?(error, status)
          while error
            return error.status_code == status if error.is_a?(VaultResponseError) || error.is_a?(VaultRedirectError)

            error = error.cause
          end
          false
        end

        # Generic requests

        # GET path: a VaultResponse whose data is the JSON as it is, or nil for no body.
        def read(path, options = nil) = perform("GET", generic_path(path), nil, query_parameters(options), options)

        # GET path, Vault's answer as it is, whatever its status (an HttpTransport::Response whose body
        # the caller wipes).
        def read_raw(path, options = nil)
          send_core("GET", generic_path(path), nil, query_parameters(options), options, deadline).first
        end

        # POST path with body (a Hash, as JSON).
        def write(path, body, options = nil)
          raise ArgumentError, "A body is required." if body.nil?

          perform("POST", generic_path(path), body, query_parameters(options), options)
        end

        # POST path with bytes (a String, sent as it is, or a SecretBuffer) as the body.
        def write_from_bytes(path, bytes, options = nil)
          raise ArgumentError, "A body is required." unless bytes.is_a?(String) || bytes.is_a?(SecretBuffer)

          v1 = generic_path(path)
          return send_bytes("POST", v1, bytes, query_parameters(options), options, nil) if bytes.is_a?(String)

          bytes.with_bytes { |copy| send_bytes("POST", v1, copy, query_parameters(options), options, nil) }
        end

        # POST path with what io reads, read into a buffer wiped once sent.
        def write_from_io(path, io, options = nil)
          raise ArgumentError, "An IO is required." unless io.respond_to?(:read)

          # Read into a buffer of its own: io.read's result, then .b, would share one, and StringIO's
          # read shares the String it reads from; the wipe below would reach neither.
          body = io.read(nil, String.new(encoding: Encoding::BINARY)) || String.new(encoding: Encoding::BINARY)
          begin
            write_from_bytes(path, body, options)
          ensure
            ArrayUtility.zero_memory(body)
          end
        end

        # GET path?list=true.
        def list(path, options = nil)
          perform("GET", generic_path(path), nil, query_parameters(options) + [%w[list true]], options)
        end

        # DELETE path.
        def delete(path, options = nil) = perform("DELETE", generic_path(path), nil, query_parameters(options), options)

        # The response wrapping_token (a VaultTokenProvider) wraps, its data read as data_type.
        def unwrap(wrapping_token, options = nil, data_type: nil)
          raise ArgumentError, "A wrapping token is required." if wrapping_token.nil?

          options = (options || VaultRequestOptions.new).with(token: wrapping_token)
          perform("PUT", "/v1/sys/wrapping/unwrap", nil, nil, options, data_type)
        end

        # For the generated methods: sends a request to path (under /v1/, escaped) with body (a Hash or
        # VaultModel, as JSON; nil for none) and query ([name, value] pairs), and reads the answer as a
        # VaultResponse whose data is data_type's (a VaultModel class; nil for the JSON as it is).
        def perform(method, path, body = nil, query = nil, options = nil, data_type = nil) # rubocop:disable Metrics/ParameterLists
          return send_bytes(method, path, nil, query, options, data_type) if body.nil?

          # Relabelled in place, not .b: that would share the buffer, and the wipe reach only a copy.
          json = JSON.generate(body).force_encoding(Encoding::BINARY)
          begin
            send_bytes(method, path, json, query, options, data_type)
          ensure
            ArrayUtility.zero_memory(json)
          end
        end

        # For the generated methods: options' mount path, or the endpoint's default.
        def self.mount_path_or(options, default_mount_path)
          mount_path = options&.mount_path
          mount_path = mount_path&.delete_prefix("/")&.delete_suffix("/")
          mount_path.nil? || mount_path.empty? ? default_mount_path : mount_path
        end

        # For the generated methods: a mount path or a secret's path, which may be several segments -
        # sent as one, its '/' escaped, which Vault decodes. A "." or ".." segment anywhere is refused, and
        # an empty one ("/", "a//b", "/a"), as the generic methods refuse them.
        def self.escape_path_segment(value, parameter = "value")
          raise ArgumentError, "A path parameter can't be empty (#{parameter})." if value.to_s.empty?

          segments = value.to_s.split("/", -1)
          raise ArgumentError, "A path parameter can't have an empty segment (#{parameter})." if segments.any?(&:empty?)
          if segments.intersect?([".", ".."])
            raise ArgumentError, "A path parameter can't hold a '.' or '..' segment: it would be resolved as a " \
                                 "relative path (#{parameter})."
          end

          escape_data(value.to_s)
        end

        # For the generated methods: a parameter that names one thing - a key, a role, a user - so is one
        # segment. A '/' is refused (Vault decodes an escaped one, so "victim/rotate" would reach another
        # endpoint with the client's token), and '\' with it, which some proxies read as '/'.
        def self.escape_name_segment(value, parameter = "value")
          value = value.to_s
          raise ArgumentError, "A path parameter can't be empty (#{parameter})." if value.empty?
          if value.match?(%r{[/\\]})
            raise ArgumentError,
                  "This parameter (#{parameter}) names one path segment, so can't hold '/' or '\\': Vault would " \
                  "read what follows as more of the path, and the request would reach another endpoint. " \
                  "Validate names that come from outside the application; for a path Vault itself allows " \
                  "a '/' in, use the generic read, write, list and delete methods."
          end
          if [".", ".."].include?(value)
            raise ArgumentError,
                  "'#{value}' can't be a path parameter (#{parameter}): it would be resolved as a relative " \
                  "path segment."
          end

          escape_data(value)
        end

        # For the generated methods: options' query parameters, to add the endpoint's own to.
        def self.query_parameters(options)
          (options&.query_parameters || []).to_a.map { |name, value| [name.to_s, value.to_s] }
        end

        # A query value as Go formats it.
        def self.format_query_value(value)
          case value
          when true then "true"
          when false then "false"
          else value.to_s
          end
        end

        # Uri.EscapeDataString: everything but unreserved characters, as UTF-8 %XX.
        def self.escape_data(value) = value.b.gsub(UNRESERVED) { |byte| format("%%%02X", byte.ord) }

        private

        def modifiers = @lock.synchronize { @modifiers }

        def update
          @lock.synchronize { @modifiers = yield @modifiers }
          nil
        end

        def query_parameters(options) = self.class.query_parameters(options)

        def deadline = @options.request_timeout.positive? ? @clock.call + @options.request_timeout : nil

        # Sends body (a String or nil) and reads the answer, as a VaultResponse or nil, within the
        # client's request_timeout.
        def send_bytes(method, path, body, query, options, data_type)
          response, uri, sent_token = send_core(method, path, body, query, options, deadline)
          read_response(method, path, uri, response, data_type, sent_token)
        rescue VaultTimeoutError
          raise VaultTimeoutError,
                "Vault didn't answer #{method} #{path} within #{GoDuration.format(@options.request_timeout)}."
        end

        def read_response(method, path, uri, response, data_type, sent_token)
          check_length(method, path, response)
          unless success?(response.status) || path == HEALTH_PATH
            raise VaultResponseError.create(response.status, response.reason, response.body, method, uri)
          end
          return nil if response.body.empty?

          parsed = VaultJson.parse(response.body, @token_protector, "Vault's response to #{method} #{path}",
                                   redact_lookup: VaultJson.token_lookup?(uri),
                                   held_tokens: -> { [sent_token, modifiers.token&.token].compact.uniq })
          return VaultResponse.read(parsed.value, data_type) if parsed.envelope

          VaultResponse.new(data: data_type ? data_type.from_json(parsed.value) : parsed.value)
        ensure
          ArrayUtility.zero_memory(response.body)
        end

        # Bounded: a misrouted proxy or an impostor could otherwise send a body of any size.
        def check_length(method, path, response)
          maximum = @options.max_response_bytes
          length = response.content_length
          if length && length > maximum
            raise InvalidDataError,
                  "Vault's response to #{method} #{path} is #{length} bytes, over MaxResponseBytes (#{maximum})."
          end
          return unless response.truncated

          raise InvalidDataError, "Vault's response to #{method} #{path} is over MaxResponseBytes (#{maximum})."
        end

        # 2xx, or 304 (a conditional read's "not modified").
        def success?(status) = status.between?(200, 299) || status == 304

        # Sends the request, retrying and following a redirect as configured, and calls the response
        # callbacks. Returns [response, the URI it answered, the protected token sent].
        def send_core(method, path, body, query, options, deadline)
          modifiers = self.modifiers.merge(options)
          uri = @transport.target_uri(path + query_string(query))
          @options.rate_limiter&.wait
          states = @replication_states&.snapshot || []
          # Asked once per request; a provider's failure is its own to retry, so isn't retried here.
          protected_token = modifiers.token&.token
          redirects = 1
          loop do
            response, request = send_with_retries(method, uri, path, body, modifiers, states, protected_token, deadline)
            target = redirect_target(response, request, redirects)
            if target.nil?
              modifiers.response_callbacks.each { |callback| callback.call(request, response) }
              @replication_states&.record(response)
              return [response, request.uri, protected_token]
            end

            redirects -= 1
            Log.following_redirect(@logger, method, path, VaultHttp.without_query(target).to_s)
            ArrayUtility.zero_memory(response.body)
            uri = target
          end
        end

        # Where a redirect response says to go, if following it is allowed; nil if it isn't a redirect.
        def redirect_target(response, request, redirects)
          status = response.status
          return nil if status < 300 || status > 399 || status == 304

          ArrayUtility.zero_memory(response.body)
          from = request.uri
          location = VaultHttp.redirect_location(from, response["location"])
          fail_redirect = ->(reason) { raise VaultRedirectError.new(status, reason, location, request.method, from) }
          # Any other 3xx - 303, which would turn a write into a GET, among them - is never followed.
          fail_redirect.call("this redirect status is not followed") unless REDIRECTS.include?(status)
          fail_redirect.call("could not read the redirect location") if location.nil?
          fail_redirect.call("redirects are disabled") unless @options.follow_redirects
          fail_redirect.call("at most one redirect is allowed") if redirects <= 0
          if from.scheme == "https" && location.scheme != "https"
            fail_redirect.call("the redirect would cause a protocol downgrade")
          end
          unless location.scheme == "https" ||
                 (location.scheme == "http" && (@options.allow_unencrypted_http || VaultHttp.loopback?(location)))
            fail_redirect.call("the redirect would send the token over unencrypted http")
          end
          fail_redirect.call(OTHER_HOST) unless @redirect_origins.include?(VaultClientOptions.origin(location))
          location
        end

        # One request, sent until it succeeds, fails in a way not worth retrying, or runs out of retries. A
        # write is sent again only when Vault can't have acted on it (see VaultRetryOptions#replayable?).
        def send_with_retries(method, uri, path, body, modifiers, states, protected_token, deadline)
          retry_options = @options.retry_options
          replayable = retry_options.replayable?(method, path)
          attempt = 0
          loop do
            request = create_request(method, uri, body, modifiers, states)
            response = nil
            failure = nil
            connected = false
            begin
              modifiers.request_callbacks.each { |callback| callback.call(request) }
              response = send_once(request, body, protected_token, deadline, -> { connected = true })
            rescue HttpRequestError, IOError => e
              raise unless attempt < retry_options.retry_max && (replayable || !connected) && @check_retry.call(nil, e)

              failure = e
            end
            return [response, request] unless failure || (attempt < retry_options.retry_max &&
              (replayable || VaultRetryOptions.not_taken_up?(response)) && @check_retry.call(response, nil))

            delay = [@backoff.call(retry_options.retry_wait_min, retry_options.retry_wait_max, attempt, response),
                     0].max
            reason = failure ? failure.message : "#{response.status} #{response.reason}"
            Log.retrying(@logger, method, path, reason, attempt + 1, retry_options.retry_max, delay)
            ArrayUtility.zero_memory(response.body) if response
            pause(delay, deadline)
            attempt += 1
          end
        end

        # Waits delay seconds, or until deadline, whichever comes first.
        def pause(delay, deadline)
          delay = [delay, deadline - @clock.call].min if deadline
          @sleeper.call(delay) if delay.positive?
        end

        # Sends request with the token, if any, decrypted only into its head (see HttpTransport).
        def send_once(request, body, protected_token, deadline, on_connected)
          timeout = deadline && (deadline - @clock.call)
          raise VaultTimeoutError, "the time ran out" if timeout && !timeout.positive?

          token = protected_token && VaultHttp.decrypt_token(@token_protector, protected_token)
          begin
            @transport.request(request.method, request.uri, timeout: timeout, read_limit: @options.max_response_bytes,
                                                            headers: request.headers, body: body, token: token,
                                                            on_connected: on_connected)
          ensure
            token&.close
          end
        end

        # A request carrying the client's headers, as vault-client-go's newRequest builds it; the token
        # is added only as it is sent.
        def create_request(method, uri, body, modifiers, states)
          headers = VaultHttp.request_headers(modifiers.namespace).to_h { |name, value| [name.downcase, [value]] }
          headers["content-type"] = ["application/json"] unless body.nil?
          modifiers.custom_headers.each { |name, values| headers[name] = values.dup }
          headers["user-agent"] = [modifiers.user_agent]
          headers["x-vault-mfa"] = modifiers.mfa_credentials.dup unless modifiers.mfa_credentials.empty?
          ttl = modifiers.response_wrapping_ttl
          headers["x-vault-wrap-ttl"] = [GoDuration.format(ttl)] if ttl.positive?
          case modifiers.replication_forwarding_mode
          when ReplicationForwardingMode::ALWAYS then headers["x-vault-forward"] = ["active-node"]
          when ReplicationForwardingMode::INCONSISTENT then headers["x-vault-inconsistent"] = ["forward-active-node"]
          end
          headers["x-vault-index"] = states.dup unless states.empty?
          Request.new(method, uri, headers)
        end

        # query, sorted by name (values of one name keep their order) as Go's url.Values.Encode sorts it.
        def query_string(query)
          return "" if query.nil? || query.empty?

          sorted = query.each_with_index.sort_by { |(name, _), index| [name, index] }.map(&:first)
          "?#{sorted.map do |name, value|
            "#{self.class.escape_data(name)}=#{self.class.escape_data(value)}"
          end.join('&')}"
        end

        # A caller's path for the generic methods, under /v1/ and escaped - refused unless it reaches
        # exactly the path it reads: '/'-separated segments with none empty, "." or ".." (with or without
        # spaces around it), no space at either end, and no '?', '#', '%', '\' or control character.
        def generic_path(path)
          raise ArgumentError, "A path is required." unless path.is_a?(String)
          unless valid_generic_path?(path)
            raise ArgumentError,
                  "The path must be '/'-separated segments with none empty, '.' or '..' (with or without spaces " \
                  "around it), no space at either end, and no '?', '#', '%', '\\' or control character; " \
                  "escape or validate names that come from outside the application before putting them in a path."
          end

          v1_path(path).b.gsub(PATH_CHARACTERS) { |byte| format("%%%02X", byte.ord) }
        end

        def valid_generic_path?(path)
          path = path.delete_prefix("/").delete_suffix("/")
          return false if path.empty? || path.match?(/\A\s|\s\z/) || path.match?(/[?#%\\[:cntrl:]]/)

          path.split("/", -1).none? { |segment| segment.empty? || [".", ".."].include?(segment.strip) }
        end

        # path under /v1/, whether or not it starts with "/", "v1/" or "/v1/" already.
        def v1_path(path)
          return path if path.start_with?("/v1/")
          return "/#{path}" if path.start_with?("v1/")
          return "/v1#{path}" if path.start_with?("/")

          "/v1/#{path}"
        end

        class << self
          private

          # [base, unix socket path or nil]: scheme://host[:port][/prefix] with no trailing '/', to put
          # /v1/... after; http://localhost for a unix socket.
          def base_address(options)
            address = options.address
            raise ArgumentError, "Vault's address is required." if address.nil?

            uri = parse_address(address)
            return unix_address(uri, address.to_s) if uri.scheme == "unix"

            unless uri.absolute? && !uri.host.to_s.empty?
              raise ArgumentError, "Vault's address #{VaultHttp.redacted(uri)} isn't absolute, e.g. https://vault.example.com:8200."
            end
            unless uri.scheme == "https" ||
                   (uri.scheme == "http" && (options.allow_unencrypted_http || VaultHttp.loopback?(uri)))
              raise ArgumentError,
                    "Vault's address #{VaultHttp.redacted(uri)} must be https; http is allowed only on a loopback " \
                    "address (a local Vault Agent or dev server), or with allow_unencrypted_http, since every " \
                    "request carries a token."
            end
            if uri.userinfo || uri.query || uri.fragment
              raise ArgumentError,
                    "Vault's address #{VaultHttp.redacted(uri)} must not hold credentials, a query or a fragment."
            end

            base = uri.dup
            base.path = uri.path.sub(%r{/+\z}, "")
            [base.to_s, nil]
          end

          def parse_address(address)
            address.is_a?(URI::Generic) ? address : URI.parse(address.to_s)
          rescue URI::InvalidURIError
            raise ArgumentError, "Vault's address (not shown: it can't be read as scheme://host) isn't a URI.",
                  cause: nil
          end

          # A Windows socket keeps its drive, in unix://C:/... or unix:///C:/.... It is matched in the
          # address as given: URI reads the first form's drive as host "C" and writes it back without
          # its colon.
          def unix_address(uri, address)
            drive = address[%r{\Aunix:///?([A-Za-z]:)/}i, 1]
            path = drive ? uri.path.to_s.delete_prefix("/#{drive}") : uri.path.to_s
            socket = URI.decode_www_form_component(path.gsub("+", "%2B"))
            if socket.delete("/").empty?
              raise ArgumentError,
                    "Vault's address #{VaultHttp.redacted(uri)} names no socket, e.g. unix:///var/run/vault.sock."
            end

            ["http://localhost", "#{drive}#{socket}"]
          end

          def check(options)
            unless options.request_timeout.is_a?(Numeric) && options.request_timeout >= 0
              raise ArgumentError, "The request timeout must not be negative."
            end
            unless options.max_response_bytes.is_a?(Integer) && options.max_response_bytes.positive?
              raise ArgumentError, "MaxResponseBytes must be positive."
            end

            options.retry_options.check
            namespace = options.namespace
            RequestModifiers.check_namespace(namespace) unless namespace.nil? || namespace.empty?
          end
        end
      end
    end
  end
end
