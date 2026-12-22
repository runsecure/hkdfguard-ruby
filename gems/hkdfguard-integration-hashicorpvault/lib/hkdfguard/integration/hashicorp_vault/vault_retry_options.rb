# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # How VaultClient retries a request that failed (vault-client-go's RetryOptions): RetryMax more
      # attempts, waiting as backoff says between them, when check_retry says so. Times are seconds.
      class VaultRetryOptions
        # The shortest and longest wait between attempts, before backoff multiplies them. Defaults 1 and 1.5.
        attr_accessor :retry_wait_min, :retry_wait_max
        # How many times to retry. 0 never retries; default 2.
        attr_accessor :retry_max
        # (response, error) -> whether to retry: response is an HttpTransport::Response or nil, error the
        # failure or nil. Default: default_retry_policy.
        attr_accessor :check_retry
        # (min, max, attempt, response) -> the wait in seconds. Default: linear_jitter_backoff.
        attr_accessor :backoff

        def initialize(retry_wait_min: 1, retry_wait_max: 1.5, retry_max: 2, check_retry: nil, backoff: nil)
          @retry_wait_min = retry_wait_min
          @retry_wait_max = retry_wait_max
          @retry_max = retry_max
          @check_retry = check_retry
          @backoff = backoff
        end

        # Retries a failure other than a certificate refused - another attempt would be refused the same
        # way - and a response with 412 (a performance standby not yet caught up), 429, or a 5xx other
        # than 501.
        def self.default_retry_policy(response, error)
          return !certificate_failure?(error) unless error.nil?
          return true if response.nil?

          status = response.status
          [0, 412, 429].include?(status) || (status >= 500 && status != 501)
        end

        # A wait between min and max, at random, times the attempt number (from 0); min times it when
        # max isn't above min.
        def self.linear_jitter_backoff(min, max, attempt, _response, random: Random)
          attempts = attempt + 1
          return min * attempts if max <= min

          (min + (random.rand * (max - min))) * attempts
        end

        def self.certificate_failure?(error)
          while error
            return true if error.is_a?(OpenSSL::SSL::SSLError)

            error = error.cause
          end
          false
        end
        private_class_method :certificate_failure?
      end
    end
  end
end
