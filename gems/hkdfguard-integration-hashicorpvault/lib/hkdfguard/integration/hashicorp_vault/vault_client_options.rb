# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # How a VaultClient connects (vault-client-go's ClientConfiguration). Times are seconds.
      class VaultClientOptions
        DEFAULT_ADDRESS = "https://127.0.0.1:8200"
        DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024

        # Vault's address (VAULT_ADDR): https, or http on a loopback address; unix:///path for a Vault
        # Agent's socket (VAULT_AGENT_ADDR). A String or URI.
        attr_accessor :address
        # Allows http to an address that isn't loopback - every token and secret then crosses the network
        # in the clear. Default false.
        attr_accessor :allow_unencrypted_http
        # Refuses http on a loopback address too, where any process on this machine could be what listens;
        # a unix socket is still allowed. Default false.
        attr_accessor :require_https
        # How long a request may take, token, retries and redirect included (VAULT_CLIENT_TIMEOUT); 0 for
        # no limit. Default 60.
        attr_accessor :request_timeout
        # The longest response body read. Default 16 MiB.
        attr_accessor :max_response_bytes
        # VaultTlsOptions.
        attr_accessor :tls
        # VaultRetryOptions.
        attr_accessor :retry_options
        # A VaultRateLimiter every request waits on (VAULT_RATE_LIMIT); nil for none.
        attr_accessor :rate_limiter
        # Sends each X-Vault-Index the client has seen with every request, so a performance standby
        # answers only once it has caught up with the client's own writes. Default false.
        attr_accessor :enforce_read_your_writes_consistency
        # Follows one 301, 302, 307 or 308 redirect, with the token, when it stays on https (or http on
        # loopback) and goes to Vault's address or one of redirect_hosts. Default false: a redirect is a
        # VaultRedirectError.
        attr_accessor :follow_redirects
        # The other places a followed redirect may go, each "scheme://host[:port]" (a String or URI): a
        # standby's api_addr, say. A redirect anywhere else is a VaultRedirectError, since it would carry
        # the token, MFA credentials, custom headers and the body. Default empty: Vault's address only.
        attr_accessor :redirect_hosts
        # The VaultTokenProvider every request is made with (VAULT_TOKEN); nil for none.
        attr_accessor :token
        # The namespace every request is made in (VAULT_NAMESPACE); nil for the root.
        attr_accessor :namespace

        def initialize(**settings)
          @address = URI(DEFAULT_ADDRESS)
          @allow_unencrypted_http = false
          @require_https = false
          @request_timeout = 60
          @max_response_bytes = DEFAULT_MAX_RESPONSE_BYTES
          @tls = VaultTlsOptions.new
          @retry_options = VaultRetryOptions.new
          @enforce_read_your_writes_consistency = false
          @follow_redirects = false
          @redirect_hosts = []
          settings.each do |name, value|
            raise ArgumentError, "Unknown client setting '#{name}'." unless respond_to?(:"#{name}=")

            public_send(:"#{name}=", value)
          end
        end

        def initialize_copy(source)
          super
          @tls = source.tls.dup
          @retry_options = source.retry_options.dup
          @redirect_hosts = source.redirect_hosts.dup
        end

        SWITCHES = %i[allow_unencrypted_http require_https follow_redirects
                      enforce_read_your_writes_consistency].freeze

        # Raises ArgumentError unless each switch is true or false: a String such as "false", bound from
        # YAML or ENV without converting it, would otherwise read as true. Refuses allow_unencrypted_http
        # with require_https, which contradict each other.
        def check_switches
          SWITCHES.each do |switch|
            value = public_send(switch)
            next if [true, false].include?(value)

            raise ArgumentError, "#{switch} must be true or false, not a #{value.class}."
          end
          return unless allow_unencrypted_http && require_https

          raise ArgumentError, "allow_unencrypted_http and require_https can't both be set."
        end

        # [scheme, host, port] a request to uri goes to, the host compared ignoring case.
        def self.origin(uri) = [uri.scheme.downcase, uri.hostname.downcase, uri.port]

        # The origin of each of redirect_hosts. Raises ArgumentError for one that isn't scheme://host[:port].
        def redirect_origins
          raise ArgumentError, "redirect_hosts must be an Array." unless redirect_hosts.is_a?(Array)

          redirect_hosts.map do |host|
            uri = host.is_a?(URI::Generic) ? host : URI.parse(host.to_s)
            unless %w[https http].include?(uri.scheme) && !uri.host.to_s.empty? && uri.path.to_s.delete("/").empty? &&
                   uri.userinfo.nil? && uri.query.nil? && uri.fragment.nil?
              raise ArgumentError, "A redirect host must be scheme://host[:port], with nothing after it."
            end

            self.class.origin(uri)
          rescue URI::InvalidURIError
            raise ArgumentError, "A redirect host must be scheme://host[:port], with nothing after it.", cause: nil
          end
        end

        # Options from vault-client-go's environment variables: VAULT_ADDR, VAULT_AGENT_ADDR (which wins),
        # VAULT_CLIENT_TIMEOUT, VAULT_RATE_LIMIT ("rate[:burst]"), VAULT_DISABLE_REDIRECTS,
        # VAULT_NAMESPACE, VAULT_TOKEN (protected with token_protector; ignored without one), the TLS
        # ones (VAULT_SKIP_VERIFY, VAULT_CACERT, VAULT_CACERT_BYTES, VAULT_CAPATH, VAULT_CLIENT_CERT,
        # VAULT_CLIENT_KEY, VAULT_TLS_SERVER_NAME) and the retry ones (VAULT_RETRY_WAIT_MIN,
        # VAULT_RETRY_WAIT_MAX, VAULT_MAX_RETRIES). An empty variable is an unset one. Raises
        # FormatError for a value that can't be used; the message never quotes it.
        # key_ring: the ring token_protector is on; VAULT_TOKEN is then kept encrypted under its current
        # key as it rotates (StaticVaultToken#keep_current). Pass it for a ring that retires keys.
        # allow_insecure_from_environment: true to let VAULT_SKIP_VERIFY turn TLS certificate
        # verification off - for development only. Without it that is a FormatError: unlike
        # vault-client-go, a variable alone never turns off the check that the server is Vault.
        # allow_ca_from_environment: true to let VAULT_CACERT, VAULT_CACERT_BYTES and VAULT_CAPATH say which
        # CAs Vault's certificate may chain to, and OpenSSL's SSL_CERT_FILE and SSL_CERT_DIR replace its
        # default ones; logged when used. Without it, any of the first three is a FormatError and the last
        # two are ignored: whoever sets one could have the client trust a server of theirs.
        def self.from_environment(token_protector = nil, env: ENV, key_ring: nil,
                                  allow_insecure_from_environment: false, allow_ca_from_environment: false)
          options = new
          value = ->(name) { env[name].nil? || env[name].empty? ? nil : env[name] }
          %w[VAULT_ADDR VAULT_AGENT_ADDR].each do |name|
            options.address = convert(name, value[name]) { |text| absolute_uri(text) } if value[name]
          end
          if value["VAULT_CLIENT_TIMEOUT"]
            options.request_timeout = convert("VAULT_CLIENT_TIMEOUT", value["VAULT_CLIENT_TIMEOUT"]) do |text|
              GoDuration.parse(text)
            end
          end
          if value["VAULT_RATE_LIMIT"]
            options.rate_limiter = convert("VAULT_RATE_LIMIT", value["VAULT_RATE_LIMIT"]) do |text|
              rate_limit(text)
            end
          end
          if value["VAULT_DISABLE_REDIRECTS"] && convert("VAULT_DISABLE_REDIRECTS",
                                                         value["VAULT_DISABLE_REDIRECTS"]) do |text|
            boolean(text)
          end
            options.follow_redirects = false
          end
          read_namespace(options, value["VAULT_NAMESPACE"])
          read_token(options, value["VAULT_TOKEN"], token_protector, key_ring)
          read_tls(options.tls, value, allow_insecure_from_environment)
          read_certificate_authorities(options.tls, value, allow_ca_from_environment)
          read_retry(options.retry_options, value)
          options
        end

        def self.read_namespace(options, namespace)
          return if namespace.nil?
          unless namespace.match?(/\A[\x20-\x7E]*\z/)
            raise FormatError,
                  "VAULT_NAMESPACE contains non-printable characters."
          end

          options.namespace = namespace
        end

        def self.read_token(options, token, token_protector, key_ring)
          return if token_protector.nil? || token.nil?
          unless VaultHttp.valid_token?(token)
            raise FormatError,
                  "VAULT_TOKEN isn't a token: printable ASCII, with no spaces."
          end

          options.token = StaticVaultToken.protect(token_protector, token.dup, key_ring: key_ring)
        end

        def self.read_tls(tls, value, allow_insecure)
          if value["VAULT_SKIP_VERIFY"]
            tls.insecure_skip_verify = convert("VAULT_SKIP_VERIFY", value["VAULT_SKIP_VERIFY"]) do |text|
              boolean(text)
            end
            if tls.insecure_skip_verify && allow_insecure != true
              raise FormatError, "VAULT_SKIP_VERIFY turns off the check that the server is Vault, and is taken from " \
                                 "the environment only with from_environment's allow_insecure_from_environment " \
                                 "argument - for development only. Unset it, or set it to false."
            end
          end
          tls.client_certificate_file = value["VAULT_CLIENT_CERT"] || tls.client_certificate_file
          tls.client_certificate_key_file = value["VAULT_CLIENT_KEY"] || tls.client_certificate_key_file
          tls.server_name = value["VAULT_TLS_SERVER_NAME"] || tls.server_name
        end

        CA_VARIABLES = %w[VAULT_CACERT VAULT_CACERT_BYTES VAULT_CAPATH].freeze
        private_constant :CA_VARIABLES

        def self.read_certificate_authorities(tls, value, allow_ca)
          tls.allow_ca_from_environment = allow_ca
          tls.environment_ca_variables = CA_VARIABLES.select { |name| value[name] }
          return if tls.environment_ca_variables.empty?

          if allow_ca != true
            raise FormatError, "#{tls.environment_ca_variables.join(', ')} would replace the certificate authorities " \
                               "Vault's certificate must chain to, and is taken from the environment only with " \
                               "from_environment's allow_ca_from_environment argument. Unset it, or name the CA in " \
                               "VaultTlsOptions."
          end
          tls.server_certificate_file = value["VAULT_CACERT"]
          tls.server_certificate_pem = value["VAULT_CACERT_BYTES"]&.b
          tls.server_certificate_directory = value["VAULT_CAPATH"]
        end

        def self.read_retry(retry_options, value)
          { "VAULT_RETRY_WAIT_MIN" => :retry_wait_min=,
            "VAULT_RETRY_WAIT_MAX" => :retry_wait_max= }.each do |name, setter|
            next unless value[name]

            retry_options.public_send(setter, convert(name, value[name]) do |text|
              GoDuration.parse(text)
            end)
          end
          return unless value["VAULT_MAX_RETRIES"]

          retry_options.retry_max = convert("VAULT_MAX_RETRIES", value["VAULT_MAX_RETRIES"]) do |text|
            Integer(text, 10)
          end
        end

        # What the block makes of value. The value isn't quoted: VAULT_ADDR, for one, can hold
        # credentials, and the message gets logged. The parser's own message says what is wrong with it.
        def self.convert(name, value)
          yield value
        rescue ArgumentError, FormatError, URI::InvalidURIError => e
          raise FormatError,
                "Configuration error: could not convert the #{name} environment variable's value: #{e.message}",
                cause: nil
        end

        def self.absolute_uri(text)
          uri = URI.parse(text)
          raise ArgumentError, "Expected an absolute URI." unless uri.absolute?

          uri
        rescue URI::InvalidURIError
          raise ArgumentError, "Expected an absolute URI.", cause: nil
        end

        # strconv.ParseBool's spellings.
        def self.boolean(text)
          return true if %w[1 t T TRUE true True].include?(text)
          return false if %w[0 f F FALSE false False].include?(text)

          raise ArgumentError, "Expected a boolean: 1, t, T, TRUE, true, True, 0, f, F, FALSE, false or False."
        end

        # "rate:burst", or "rate" with a burst of the rate rounded down (at least 1).
        def self.rate_limit(text)
          rate, colon, burst = text.partition(":")
          rate = Float(rate)
          return VaultRateLimiter.new(rate, Integer(burst, 10)) unless colon.empty?

          VaultRateLimiter.new(rate, rate.finite? ? [1, rate.floor].max : 1)
        end

        private_class_method :read_namespace, :read_token, :read_tls, :read_certificate_authorities, :read_retry,
                             :convert, :absolute_uri, :boolean, :rate_limit
      end
    end
  end
end
