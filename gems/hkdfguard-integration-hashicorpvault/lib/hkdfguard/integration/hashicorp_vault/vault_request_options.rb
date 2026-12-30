# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Settings for one request, on top of the client's (vault-client-go's RequestOption): any set
      # replaces the client's, and MFA credentials, custom headers and callbacks add to them. Times are
      # seconds. mount_path and query_parameters ([name, value] pairs) are for the generated methods, as is
      # allow_reserved_mount_segments (default false): true for a secrets engine really mounted at a path
      # with sys, auth or identity after its first segment ("team/sys"), or whose KV version 1 secrets'
      # paths hold one. They are refused otherwise, since after a namespace they are its own API.
      VaultRequestOptions = Data.define(:token, :namespace, :mfa_credentials, :response_wrapping_ttl, :custom_headers,
                                        :request_callbacks, :response_callbacks, :mount_path, :query_parameters,
                                        :replication_forwarding_mode, :allow_reserved_mount_segments) do
        # One keyword per member, each with its default.
        def initialize(
          token: nil, namespace: nil, mfa_credentials: nil, response_wrapping_ttl: nil, custom_headers: nil,
          request_callbacks: nil, response_callbacks: nil, mount_path: nil, query_parameters: nil,
          replication_forwarding_mode: ReplicationForwardingMode::NONE, allow_reserved_mount_segments: false
        )
          super
        end
      end

      # What every request a client makes carries, merged with a request's options.
      class RequestModifiers
        HEADER_NAME = /\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/
        HEADER_VALUE = /\A[\t\x20-\x7E]*\z/
        PRINTABLE = /\A[\x20-\x7E]*\z/
        private_constant :HEADER_NAME, :HEADER_VALUE, :PRINTABLE

        attr_reader :user_agent, :token, :namespace, :mfa_credentials, :response_wrapping_ttl,
                    :replication_forwarding_mode, :custom_headers, :request_callbacks, :response_callbacks

        # One keyword per setting: a client's settings are a flat set of independent values.
        def initialize( # rubocop:disable Metrics/ParameterLists
          user_agent: nil, token: nil, namespace: nil, mfa_credentials: [], response_wrapping_ttl: 0,
          replication_forwarding_mode: ReplicationForwardingMode::NONE, custom_headers: {},
          request_callbacks: [], response_callbacks: []
        )
          @user_agent = user_agent
          @token = token
          @namespace = namespace
          @mfa_credentials = mfa_credentials.freeze
          @response_wrapping_ttl = response_wrapping_ttl
          @replication_forwarding_mode = replication_forwarding_mode
          @custom_headers = custom_headers.freeze
          @request_callbacks = request_callbacks.freeze
          @response_callbacks = response_callbacks.freeze
          freeze
        end

        # A copy with changes.
        def with(**changes)
          self.class.new(user_agent: user_agent, token: token, namespace: namespace, mfa_credentials: mfa_credentials,
                         response_wrapping_ttl: response_wrapping_ttl,
                         replication_forwarding_mode: replication_forwarding_mode,
                         custom_headers: custom_headers, request_callbacks: request_callbacks,
                         response_callbacks: response_callbacks, **changes)
        end

        # These with a request's options on top. Raises ArgumentError for a namespace, MFA credential or
        # custom header that can't be sent.
        def merge(options)
          return self if options.nil?

          namespace = options.namespace
          self.class.check_namespace(namespace) unless namespace.nil? || namespace.empty?
          self.class.validate_mfa_credentials(options.mfa_credentials || [])
          headers = self.class.validate_custom_headers(options.custom_headers)
          ttl = self.class.check_wrapping_ttl(options.response_wrapping_ttl)
          mode = options.replication_forwarding_mode
          mode = replication_forwarding_mode if mode.nil? || mode == ReplicationForwardingMode::NONE
          with(token: options.token || token,
               namespace: namespace.nil? || namespace.empty? ? self.namespace : namespace,
               mfa_credentials: mfa_credentials + (options.mfa_credentials || []).map(&:dup),
               response_wrapping_ttl: ttl.nil? || ttl.zero? ? response_wrapping_ttl : ttl,
               replication_forwarding_mode: mode,
               custom_headers: headers.empty? ? custom_headers : merge_headers(headers),
               request_callbacks: request_callbacks + Array(options.request_callbacks),
               response_callbacks: response_callbacks + Array(options.response_callbacks))
        end

        # ttl, unless it isn't nil or a non-negative number (ArgumentError), as the client's setter
        # checks: a negative TTL would otherwise replace the client's and send the response unwrapped.
        def self.check_wrapping_ttl(ttl)
          return ttl if ttl.nil? || (ttl.is_a?(Numeric) && ttl >= 0)

          raise ArgumentError, "The wrapping TTL must be a non-negative number of seconds."
        end

        # Raises ArgumentError unless namespace is printable ASCII.
        def self.check_namespace(namespace)
          return if namespace.is_a?(String) && PRINTABLE.match?(namespace)

          raise ArgumentError, "The namespace '#{namespace}' contains non-printable characters."
        end

        def self.validate_mfa_credentials(credentials)
          return if credentials.all? do |credential|
            credential.is_a?(String) && !credential.empty? && PRINTABLE.match?(credential)
          end

          raise ArgumentError, "An MFA credential must be non-empty printable ASCII."
        end

        # headers (names to a String or an Array of them) checked, as names (lower case) to frozen Arrays.
        def self.validate_custom_headers(headers)
          return {} if headers.nil?

          headers.to_h do |name, values|
            name = name.to_s
            unless HEADER_NAME.match?(name)
              raise ArgumentError, "A custom header must have a name of letters, digits and !#$%&'*+-.^_`|~ only."
            end
            if name.downcase.start_with?("x-vault-")
              raise ArgumentError,
                    "The custom header '#{name}' isn't allowed: the 'X-Vault-' prefix is for the client's own use."
            end
            raise ArgumentError, "The custom header '#{name}' has no values." if values.nil?

            values = Array(values)
            unless values.all? { |value| value.is_a?(String) && HEADER_VALUE.match?(value) }
              # The value isn't quoted: it may be a credential.
              raise ArgumentError, "A value of the custom header '#{name}' is null or holds a character other than " \
                                   "printable ASCII, space or tab, such as CR or LF."
            end
            [name.downcase, values.map(&:dup).freeze]
          end
        end

        private

        def merge_headers(headers) = custom_headers.merge(headers)
      end
    end
  end
end
