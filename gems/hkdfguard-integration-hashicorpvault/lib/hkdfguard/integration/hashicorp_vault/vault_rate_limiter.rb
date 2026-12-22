# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # A token bucket shared by the requests of every client given it (VAULT_RATE_LIMIT): up to burst
      # at once, then requests_per_second.
      class VaultRateLimiter
        attr_reader :requests_per_second, :burst

        # clock and sleeper are for tests.
        def initialize(requests_per_second, burst, clock: nil, sleeper: Kernel.method(:sleep))
          unless requests_per_second.is_a?(Numeric) && requests_per_second.to_f.finite? && requests_per_second.positive?
            raise ArgumentError, "The rate must be a positive number."
          end
          raise ArgumentError, "The burst must be at least 1." unless burst.is_a?(Integer) && burst >= 1

          @requests_per_second = requests_per_second
          @burst = burst
          @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
          @sleeper = sleeper
          @mutex = Mutex.new
          @tokens = burst.to_f
          @updated = @clock.call
        end

        # Waits for this request's turn, reserved now so a request behind it waits for its own as well.
        # A wait that is interrupted gives the turn back.
        def wait
          wait = @mutex.synchronize do
            now = @clock.call
            @tokens = [burst, @tokens + ((now - @updated) * requests_per_second)].min
            @updated = now
            @tokens -= 1
            @tokens >= 0 ? 0 : -@tokens / requests_per_second
          end
          return if wait <= 0

          begin
            @sleeper.call(wait)
          rescue Exception # rubocop:disable Lint/RescueException
            @mutex.synchronize { @tokens = [burst, @tokens + 1].min }
            raise
          end
        end
      end
    end
  end
end
