# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # A request to Vault failed (.NET's HttpRequestException): status_code is the HTTP status Vault
      # answered with, or nil when there was no answer (connection refused or lost, DNS, TLS).
      class HttpRequestError < StandardError
        include HkdfGuard::Error

        attr_reader :status_code

        def initialize(message = nil, status_code: nil)
          super(message)
          @status_code = status_code
        end
      end

      # Vault answered with a status outside 200-399 (vault-client-go's ResponseError).
      class VaultResponseError < HttpRequestError
        # errors: what Vault listed, empty if nothing. raw_response_bytes: the body, when it held no
        # error list - never quoted in the message, which gets logged: a body that isn't Vault's (a
        # proxy's page) may echo the request. request_uri: without its user info, query or fragment.
        attr_reader :errors, :raw_response_bytes, :request_method, :request_uri

        def initialize(message, status_code:, errors:, raw_response_bytes:, request_method:, request_uri:)
          super(message, status_code: status_code)
          @errors = errors.freeze
          @raw_response_bytes = raw_response_bytes
          @request_method = request_method
          @request_uri = VaultHttp.without_query(request_uri)
        end

        # The error for a response: the errors body lists, as {"errors":[...]} or {"error":"..."};
        # failing those, the body itself. The message is one line, whatever Vault, or a proxy in front of
        # it, says, so it can't forge another where it is logged; #errors holds what was said, as it was.
        def self.create(status, reason, body, request_method, request_uri)
          reason = reason.nil? || reason.empty? ? status.to_s : Diagnostics::LogText.single_line(reason)
          errors = vault_errors(body)
          fields = { status_code: status, request_method: request_method, request_uri: request_uri }
          if errors
            listed = capped(Diagnostics::LogText.single_line(errors.join(", ")))
            return new("#{status} #{reason}: #{listed}", errors: errors, raw_response_bytes: nil, **fields)
          end

          raw = body.nil? || body.empty? ? nil : body.b
          message = "#{status} #{reason}"
          message += ": the response isn't Vault's error list (#{raw.bytesize} bytes, in raw_response_bytes)" if raw
          new(message, errors: [], raw_response_bytes: raw, **fields)
        end

        # text, cut to VaultHttp::MAX_ERROR_BODY_BYTES: a message is logged, and the body can be as long as
        # max_response_bytes. The whole list stays in #errors.
        def self.capped(text)
          limit = VaultHttp::MAX_ERROR_BODY_BYTES
          return text if text.bytesize <= limit

          "#{text.byteslice(0, limit).scrub('')}... (#{text.bytesize - limit} more bytes, in errors)"
        end
        private_class_method :capped

        # The errors body lists, as {"errors":[...]} (every one a string) or {"error":"..."}; nil when it
        # lists none, or isn't JSON.
        def self.vault_errors(body)
          return nil if body.nil? || body.empty?

          root = JSON.parse(body.b.force_encoding(Encoding::UTF_8))
          return nil unless root.is_a?(Hash)

          errors = root["errors"]
          return errors if errors.is_a?(Array) && !errors.empty? && errors.all?(String)

          error = root["error"]
          error.is_a?(String) && !error.empty? ? [error] : nil
        rescue JSON::ParserError, EncodingError
          nil
        end
        private_class_method :vault_errors
      end

      # Vault answered with a redirect the client wouldn't follow (vault-client-go's RedirectError).
      class VaultRedirectError < HttpRequestError
        attr_reader :reason, :redirect_location, :request_method, :request_uri

        def initialize(status_code, reason, redirect_location, request_method, request_uri)
          super("#{status_code}: redirect error: #{reason}", status_code: status_code)
          @reason = reason
          @redirect_location = redirect_location && VaultHttp.without_query(redirect_location)
          @request_method = request_method
          @request_uri = VaultHttp.without_query(request_uri)
        end
      end

      # A request outlived its time (.NET's timed-out cancellation): transient, as one is there.
      class VaultTimeoutError < Timeout::Error
        include HkdfGuard::Error
      end
    end
  end
end
