# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # How VaultClient retries a request that failed (vault-client-go's RetryOptions): RetryMax more
      # attempts, waiting as backoff says between them, when check_retry says so. Times are seconds.
      # Unlike vault-client-go, a write that Vault may have acted on isn't sent again: see replay_writes.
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
        # Whether a write (POST, PUT or PATCH) that Vault may have acted on is sent again: after a 5xx, or a
        # connection lost once it was made. false by default, since a write sent twice may be made twice (a
        # second token, secret ID or version). A write whose connection was never made, or that Vault
        # answered 412 or 429, is retried either way; sys/wrapping/unwrap and rewrap, which use up their
        # token, are never sent again after anything else. check_retry is asked only about what this allows.
        attr_accessor :replay_writes

        def initialize(retry_wait_min: 1, retry_wait_max: 1.5, retry_max: 2, check_retry: nil, backoff: nil,
                       replay_writes: false)
          @retry_wait_min = retry_wait_min
          @retry_wait_max = retry_wait_max
          @retry_max = retry_max
          @check_retry = check_retry
          @backoff = backoff
          @replay_writes = replay_writes
        end

        # Raises ArgumentError for a wait that isn't zero or more, or a replay_writes that isn't true or false.
        def check
          unless [retry_wait_min, retry_wait_max].all? { |wait| wait.is_a?(Numeric) && wait >= 0 }
            raise ArgumentError, "The retry waits must not be negative."
          end
          return if [true, false].include?(replay_writes)

          raise ArgumentError, "replay_writes must be true or false, not a #{replay_writes.class}."
        end

        # Whether a request may be sent again though Vault may have acted on it: it isn't a write, or
        # replay_writes allows it and it doesn't use up its token.
        def replayable?(method, path)
          return true unless %w[POST PUT PATCH].include?(method)

          replay_writes && !self.class.single_use?(path)
        end

        # Whether response means Vault turned the request away before acting on it: a replication state it
        # hadn't reached yet, or a rate limit.
        def self.not_taken_up?(response) = [412, 429].include?(response.status)

        # Whether path (under /v1/) uses up the token it is sent with - sys/wrapping/unwrap or rewrap - as
        # Vault reads it: percent-decoded, with empty segments ignored, under any namespace given in it.
        def self.single_use?(path)
          *before, sys, wrapping, last = URI::DEFAULT_PARSER.unescape(path).split("/").reject(&:empty?)
          before.first == "v1" && sys == "sys" && wrapping == "wrapping" && %w[unwrap rewrap].include?(last)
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
