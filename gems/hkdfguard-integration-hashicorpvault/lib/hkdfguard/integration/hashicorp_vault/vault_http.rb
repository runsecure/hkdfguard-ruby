# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # The rules every HkdfGuard request to Vault follows, for code that makes its own requests rather
      # than going through VaultClient - HashiCorpVaultSecretCache, which reads secrets into memory it
      # wipes itself: where requests may go, which tokens and paths can be sent, how a token is
      # decrypted for a request, which failures are worth retrying and how long to wait, and what
      # Vault's error responses say. HttpTransport sends the requests.
      module VaultHttp
        # The longest token a token source may supply, in characters.
        MAX_TOKEN_LENGTH = 2048
        # The longest wait retry_delay returns, jitter aside, in seconds.
        MAX_RETRY_DELAY = 10
        # The fewest and most retries the secret cache allows.
        MIN_RETRY_COUNT = 3
        MAX_RETRY_COUNT = 10
        # The most bytes read of an error body; Vault's own are far smaller.
        MAX_ERROR_BODY_BYTES = 64 * 1024

        SEGMENT = /\A[A-Za-z0-9\-_.]+\z/
        LOOPBACK_NAMES = %w[localhost loopback].freeze
        # What Vault serves itself directly under /v1/, and under each namespace's path: never where a
        # secrets engine is mounted.
        RESERVED_SEGMENTS = %w[sys auth identity].freeze
        private_constant :SEGMENT, :LOOPBACK_NAMES, :RESERVED_SEGMENTS

        module_function

        # Whether token can go in a header: non-empty printable ASCII, with no spaces. Reads the bytes
        # in place: token.b would share a long token's buffer, beyond the reach of its wipe.
        def valid_token?(token)
          token.is_a?(String) && !token.empty? && token.each_byte.all? { |byte| byte.between?(0x21, 0x7E) }
        end

        # Whether path is '/'-separated segments, each valid_path_segment?: a path that stays where it's put.
        def valid_path?(path)
          path.is_a?(String) && !path.empty? && path.split("/", -1).all? { |segment| valid_path_segment?(segment) }
        end

        # Whether segment is ASCII letters, digits, '-', '_' and '.', and not empty, "." or "..".
        def valid_path_segment?(segment)
          segment.is_a?(String) && SEGMENT.match?(segment) && segment != "." && segment != ".."
        end

        # /v1/ under Vault's address (a String or URI) - the base every API path goes after - as a URI,
        # refusing an address that would send tokens in the clear or that carries credentials, a query
        # or a fragment. A path in the address is kept as a prefix (Vault behind a reverse proxy).
        # require_https: refuses http on a loopback address too. Raises ArgumentError for any of those.
        def api_base(address, require_https: false)
          uri = parse(address)
          unless absolute?(uri)
            raise ArgumentError, "Vault's address #{redacted(uri)} isn't absolute, e.g. https://vault.example.com:8200."
          end

          check_https_required(uri, require_https)
          unless uri.scheme == "https" || (uri.scheme == "http" && loopback?(uri))
            raise ArgumentError, "Vault's address #{redacted(uri)} must be https; http is allowed only on a loopback " \
                                 "address (a local Vault Agent or dev server), since every request carries a token."
          end
          if uri.userinfo || uri.query || uri.fragment
            raise ArgumentError, "Vault's address #{redacted(uri)} must not hold credentials, a query or a fragment."
          end

          base = uri.dup
          base.path = "#{uri.path.sub(%r{/+\z}, '')}/v1/"
          base
        end

        # Raises ArgumentError when require_https is set and uri isn't https.
        def check_https_required(uri, require_https)
          return if !require_https || uri.scheme == "https"

          raise ArgumentError, "Vault's address #{redacted(uri)} must be https: require_https is set, which refuses " \
                               "http on a loopback address too."
        end

        # address as an error message may quote it: scheme, host, port and path only. Credentials, a
        # query and a fragment can each hold a secret, and error messages get logged; an address that
        # isn't absolute isn't quoted at all - nor one with another scheme, whose rest can be anything:
        # "admin:password@host" reads as the scheme "admin".
        def redacted(uri)
          return "(not shown: it can't be read as scheme://host)" unless uri.is_a?(URI::Generic) && absolute?(uri)
          return "(not shown beyond its scheme, '#{uri.scheme}')" unless %w[https http unix].include?(uri.scheme)

          "'#{without_query(uri)}'"
        end

        # Where a Location header sends a request made to from: header resolved against from, so a
        # relative or scheme-relative one ("//host/path") names its host; nil when it can't be read.
        def redirect_location(from, header)
          return nil if header.nil? || header.empty?

          location = URI.parse(header)
          location = URI.join(from, location) unless location.absolute?
          # An opaque location ("https:evil.example") parses as absolute, with no host.
          location.host.to_s.empty? ? nil : location
        rescue URI::Error
          nil
        end

        # uri (a URI) without its user info, query or fragment, any of which can hold a secret: for the
        # URIs errors keep.
        def without_query(uri)
          return uri unless uri.is_a?(URI::Generic) && (uri.userinfo || uri.query || uri.fragment)

          bare = uri.dup
          bare.user = nil
          bare.query = nil
          bare.fragment = nil
          bare
        end

        # Whether uri is on this machine, so plain http may carry a token to it: a loopback IP address
        # (127.0.0.0/8, ::1), or "localhost" resolving only to loopback addresses - a resolver (a hosts
        # file entry, or DNS) could send the name anywhere. resolve: host -> addresses, for tests.
        def loopback?(uri, resolve: nil)
          return false unless uri.is_a?(URI::Generic) && absolute?(uri)

          host = uri.hostname
          literal = ip_address(host)
          return literal.loopback? if literal
          return false unless LOOPBACK_NAMES.include?(host.downcase)

          addresses = (resolve || method(:resolve)).call(host)
          !addresses.empty? && addresses.all? { |address| ip_address(address)&.loopback? }
        rescue SocketError
          false
        end

        # Refuses a secrets engine's mount path that holds sys, auth or identity as one of its segments
        # (ignoring ASCII case). Those are Vault's own APIs, at the top level and under every namespace:
        # Vault Enterprise and HCP Vault take a namespace as a path prefix, so a KV read with the mount path
        # "admin/sys" calls namespace admin's sys API. allow_reserved_segments: true allows them after the
        # first segment, for an engine really mounted at such a path ("team/sys"); the first is refused
        # regardless. Raises ArgumentError.
        def check_secrets_mount_path(mount_path, allow_reserved_segments)
          segments(mount_path).each_with_index do |segment, index|
            next unless reserved?(segment) && (index.zero? || allow_reserved_segments != true)

            nested = " under a namespace" unless index.zero?
            unless_mounted = "; set allow_reserved_mount_segments if one really is" unless index.zero?
            raise ArgumentError, "The mount path #{quoted(mount_path)} has the segment '#{segment}', which is " \
                                 "Vault's own API#{nested} and never where a secrets engine is mounted" \
                                 "#{unless_mounted}."
          end
        end

        # Refuses a secret's path that goes straight after a mount path, as a KV version 1 path does, and
        # holds sys, auth or identity as a segment, unless allow_reserved_segments is true. When the mount
        # path and what comes before the segment are really namespaces, it reaches that namespace's own API,
        # whatever check_secrets_mount_path made of the mount path; Vault decodes an escaped '/' first, so
        # escaping the path doesn't help. Raises ArgumentError.
        def check_secret_path_after_mount(path, allow_reserved_segments)
          return if allow_reserved_segments == true || segments(path).none? { |segment| reserved?(segment) }

          # The path names a secret, so isn't quoted.
          raise ArgumentError, "The secret's path has a segment that is Vault's own API (sys, auth or identity), " \
                               "which it calls if what comes before it is a namespace; set " \
                               "allow_reserved_mount_segments if the mount path really is a secrets engine's."
        end

        # Checks the settings the secret cache uses: where the engine is mounted (check_secrets_mount_path
        # too), the namespace (nil for none), each attempt's timeout (seconds), and how often and how soon
        # (seconds) to retry. Raises ArgumentError.
        def check_settings(mount_path, namespace, timeout, retry_count, retry_delay,
                           allow_reserved_mount_segments: false)
          raise ArgumentError, "The mount path '#{mount_path}' isn't a Vault path." unless valid_path?(mount_path)

          check_secrets_mount_path(mount_path, allow_reserved_mount_segments)
          if !namespace.nil? && !valid_path?(namespace)
            raise ArgumentError, "The namespace '#{namespace}' isn't a Vault path."
          end
          raise ArgumentError, "The timeout must be positive." unless timeout.is_a?(Numeric) && timeout.positive?
          unless retry_count.is_a?(Integer) && retry_count.between?(MIN_RETRY_COUNT, MAX_RETRY_COUNT)
            raise ArgumentError, "RetryCount must be #{MIN_RETRY_COUNT}-#{MAX_RETRY_COUNT}."
          end
          return if retry_delay.is_a?(Numeric) && retry_delay.between?(0, MAX_RETRY_DELAY)

          raise ArgumentError, "RetryDelay must be zero to #{MAX_RETRY_DELAY} seconds."
        end

        # The headers every HkdfGuard request to Vault carries: X-Vault-Request, which a Vault Agent or
        # proxy configured with require_request_header requires, and X-Vault-Namespace unless namespace
        # is nil.
        def request_headers(namespace)
          headers = { "X-Vault-Request" => "true" }
          headers["X-Vault-Namespace"] = namespace unless namespace.nil?
          headers
        end

        # Yields, and yields again after a wait each time the block fails transiently (transient?), at
        # most retry_count more times: retry_delay(delay, retry) plus a random 0-100 ms. The last failure,
        # or one that isn't transient, propagates as it is. sleeper and random are for tests.
        def with_retries(retry_count, delay, sleeper: Kernel.method(:sleep), random: Random)
          raise ArgumentError, "A block is required." unless block_given?

          retry_number = 0
          begin
            yield
          rescue StandardError, Timeout::Error => e
            raise unless retry_number < retry_count && transient?(e)

            sleeper.call(retry_delay(delay, retry_number, random.rand(0..100)))
            retry_number += 1
            retry
          end
        end

        # The wait in seconds before retry number retry (0 for the first): base_delay, doubled for each
        # retry before it, at most MAX_RETRY_DELAY - plus jitter_milliseconds, so clients retrying
        # together spread out.
        def retry_delay(base_delay, retry_number, jitter_milliseconds)
          [base_delay * (2**retry_number), MAX_RETRY_DELAY].min + (jitter_milliseconds/1000r)
        end

        # Whether another attempt may not meet error: no answer at all (connection refused or reset,
        # DNS, TLS), a connection lost mid-response, a timeout, or Vault busy or briefly unable to answer
        # - an HttpRequestError carrying 429, or a 5xx other than 501.
        def transient?(error)
          case error
          when HttpRequestError
            status = error.status_code
            status.nil? || status == 429 || (status >= 500 && status != 501)
          when Timeout::Error then true
          when IOError then !error.is_a?(HkdfGuard::Error)
          else false
          end
        end

        # The errors Vault listed in an error response body: its "errors" array, each as text (a string
        # as it is, anything else as its JSON); empty if the array is, or if there is none and the body is
        # a KV version 2 answer for a deleted version (a "data" object holding "metadata"); nil for
        # anything else - a proxy's page or its JSON ({}, {"message":"no route"}), which must not read as
        # Vault's "nothing here" - or a body longer than MAX_ERROR_BODY_BYTES.
        def read_errors(body)
          return nil if body.nil? || body.bytesize > MAX_ERROR_BODY_BYTES

          root = JSON.parse(body.b.force_encoding(Encoding::UTF_8))
          return nil unless root.is_a?(Hash)
          return kv_v2_version?(root) ? [] : nil unless root.key?("errors")

          errors = root["errors"]
          if errors.is_a?(Array)
            errors.map { |e| e.is_a?(String) ? e : JSON.generate(e) }
          end
        rescue JSON::ParserError, EncodingError
          nil
        end

        # Whether root is KV version 2's answer for a deleted or destroyed latest version:
        # {"data":{"data":null,"metadata":{...}}}.
        def kv_v2_version?(root)
          data = root["data"]
          data.is_a?(Hash) && data["metadata"].is_a?(Hash)
        end

        # The token protected_token holds, decrypted with token_protector into a SecretBuffer the caller
        # closes. Refused unless it is protected by token_protector - it parses, its key version is on
        # the ring, and it authenticates under the protector's purpose - and is a token. The protector's
        # errors aren't chained: a parser handed an unprotected token could quote it.
        # Raises InvalidOperationError.
        def decrypt_token(token_protector, protected_token)
          raise ArgumentError, "A token protector is required." if token_protector.nil?
          if !protected_token.is_a?(String) || protected_token.empty?
            raise InvalidOperationError, "The Vault token provider returned no token."
          end

          token = protected_decrypt(token_protector, protected_token)
          valid = token.with_bytes { |bytes| valid_token?(bytes) }
          return token if valid

          token.close
          raise InvalidOperationError, "The protected Vault token isn't a token: printable ASCII, with no spaces."
        end

        def protected_decrypt(token_protector, protected_token)
          token_protector.decrypt_bytes(protected_token)
        rescue KeyNotFoundError
          raise InvalidOperationError,
                "The Vault token provider returned a token protected under a key version the key ring no longer " \
                "holds: retired since the token was protected, or from another ring. Protect it with " \
                "StaticVaultToken.protect(token_protector, token, key_ring: key_ring), or call keep_current, so it " \
                "is encrypted again as the ring rotates.", cause: nil
        rescue FormatError, CryptographicError, KeyError, ArgumentError
          raise InvalidOperationError,
                "The Vault token provider returned a token that isn't protected by the token protector it was " \
                "given: hand over token_protector.encrypt(token), never the token itself.", cause: nil
        end
        private_class_method :protected_decrypt

        def parse(address)
          case address
          when URI::Generic then address
          when String then URI.parse(address)
          else raise ArgumentError, "Vault's address is required."
          end
        rescue URI::InvalidURIError
          raise ArgumentError, "Vault's address (not shown: it can't be read as scheme://host) isn't a URI.", cause: nil
        end
        private_class_method :parse

        def absolute?(uri) = uri.absolute? && !uri.host.to_s.empty?
        private_class_method :absolute?

        def ip_address(text)
          IPAddr.new(text)
        rescue IPAddr::Error
          nil
        end
        private_class_method :ip_address

        def segments(path) = path.b.split("/").reject(&:empty?)
        private_class_method :segments

        def reserved?(segment) = RESERVED_SEGMENTS.include?(segment.downcase(:ascii))
        private_class_method :reserved?

        def quoted(text) = "'#{Diagnostics::LogText.single_line(text)[0, 256]}'"
        private_class_method :quoted

        def resolve(host) = Addrinfo.getaddrinfo(host, nil, nil, :STREAM).map(&:ip_address)
        private_class_method :resolve
      end
    end
  end
end
