# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # Counts how many times one DEK has encrypted, under either AEAD. With random 96-bit nonces,
      # NIST SP 800-38D caps a key at 2^32 encryptions; past that a repeated nonce - which breaks
      # confidentiality and integrity for everything under the key - is no longer negligible. One
      # budget is shared by every session on the same key. Thread-safe.
      #
      # A budget belongs to the process that made it. In a forked child each process would count
      # its own copy of the same key's encryptions, so #consume raises InvalidOperationError there:
      # build keys after forking. Decryption doesn't consume, so it still works.
      class EncryptionBudget
        # Half the NIST limit, leaving headroom below it.
        DEFAULT_LIMIT = 1 << 31
        # Where a warning is raised: one eighth of the limit.
        DEFAULT_WARNING_THRESHOLD = 1 << 28

        attr_reader :warning_threshold, :limit

        def initialize(warning_threshold: DEFAULT_WARNING_THRESHOLD, limit: DEFAULT_LIMIT)
          raise ArgumentError, "Limit must be positive." unless limit.is_a?(Integer) && limit >= 1
          unless warning_threshold.is_a?(Integer) && warning_threshold.between?(1, limit)
            raise ArgumentError, "Warning threshold must be between 1 and the limit."
          end

          @warning_threshold = warning_threshold
          @limit = limit
          @count = 0
          @lock = Mutex.new
          @pid = Process.pid
        end

        # Encryptions performed so far under this key.
        def count = @lock.synchronize { @count }

        # Reserves one encryption. True exactly once, for the reservation that reaches the warning
        # threshold. Raises EncryptionLimitReachedError once the limit is reached.
        def consume
          if Process.pid != @pid
            raise InvalidOperationError,
                  "This key was made in process #{@pid}, and this is #{Process.pid}, a fork of it: each process " \
                  "would count the key's encryptions separately. Make keys after forking; decryption still works."
          end

          @lock.synchronize do
            if @count >= limit
              raise EncryptionLimitReachedError,
                    "This key has reached its encryption limit of #{limit} and must be rotated; decryption still works."
            end

            @count += 1
            @count == warning_threshold
          end
        end
      end
    end
  end
end
