# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Where a request to a performance standby is sent (VaultClient#replication_forwarding_mode).
      module ReplicationForwardingMode
        # Answered by whichever node receives it.
        NONE = :none
        # Forwarded to the active node: X-Vault-Forward: active-node.
        ALWAYS = :always
        # Forwarded to the active node when the standby isn't caught up: X-Vault-Inconsistent.
        INCONSISTENT = :inconsistent
        ALL = [NONE, ALWAYS, INCONSISTENT].freeze
      end

      # A replication state from an X-Vault-Index header: "v1:cluster:local:replicated:hmac", base64.
      VaultReplicationState = Data.define(:cluster, :local_index, :replicated_index) do
        # The state raw holds, its HMAC checked against hmac_key when one is given. Raises FormatError.
        def self.parse(raw, hmac_key = nil)
          raise ArgumentError, "A replication state is required." unless raw.is_a?(String)

          decoded = decode(raw)
          state, _, hmac = decoded.rpartition(":")
          raise FormatError, "Invalid replication state header format." unless decoded.include?(":")
          raise FormatError, "Invalid replication state header HMAC '#{hmac}'." unless hmac.match?(/\A(?:\h\h)*\z/)
          if hmac_key && !hmac_key.empty? && !hmac?(hmac_key, state, [hmac].pack("H*"))
            raise FormatError, "Invalid replication state header HMAC (mismatch)."
          end

          pieces = state.split(":", -1)
          unless pieces.size == 4 && pieces[0] == "v1" && !pieces[1].empty?
            raise FormatError, "Invalid replication state header format."
          end

          new(pieces[1], index(pieces[2], "local"), index(pieces[3], "replicated"))
        end

        def self.decode(raw)
          unless raw.match?(%r{\A[A-Za-z0-9+/]*={0,2}\z})
            raise FormatError,
                  "Could not decode the replication state: it isn't base64."
          end

          raw.unpack1("m").force_encoding(Encoding::UTF_8)
        end

        def self.index(text, what)
          raise FormatError, "Invalid #{what} index in replication state header." unless text.match?(/\A[0-9]+\z/)

          value = Integer(text, 10)
          raise FormatError, "Invalid #{what} index in replication state header." if value >= 2**64

          value
        end

        # Whether mac is state's HMAC-SHA256 under key, compared in constant time.
        def self.hmac?(key, state, mac)
          expected = OpenSSL::HMAC.digest("SHA256", key, state)
          mac.bytesize == expected.bytesize && OpenSSL.fixed_length_secure_compare(expected, mac)
        end
        private_class_method :decode, :index, :hmac?
      end

      # Read-your-writes consistency by hand (vault-client-go's replication helpers), for requests
      # outside a client that enforces it itself.
      module VaultReplication
        INDEX_HEADER = "X-Vault-Index"

        module_function

        # A response callback handing record each response's X-Vault-Index, or nil.
        def record_replication_state(&record)
          raise ArgumentError, "A block is required." unless record

          ->(_request, response) { record.call(first_state(response[INDEX_HEADER])) }
        end

        # The first of an X-Vault-Index header's comma-separated states, or nil.
        def first_state(header)
          header.nil? ? nil : header.split(",").first&.strip
        end

        # A request callback adding each state as an X-Vault-Index header.
        def require_replication_states(*states)
          copy = states.flatten.map(&:dup).freeze
          ->(request) { copy.each { |state| request.add_header(INDEX_HEADER, state) } }
        end

        # old_states with new_state merged in, as vault-client-go merges them: each old state newer than
        # new_state kept, each older replaced, each concurrent kept beside it; sorted, without duplicates.
        def merge_replication_states(old_states, new_state)
          raise ArgumentError, "A new state is required." unless new_state.is_a?(String)
          return [new_state] if old_states.empty? || old_states.size > 2

          merged = []
          old_states.each do |old|
            case compare(old, new_state)
            when 1 then merged << old
            when -1 then merged << new_state
            else merged.push(old, new_state)
            end
          end
          merged.map(&:strip).reject(&:empty?).uniq.sort
        rescue FormatError
          [new_state]
        end

        # 1 when s1 is at or past s2 on both indexes, -1 when at or before, 0 when neither. Raises
        # FormatError for states that don't parse or are from different clusters.
        def compare(state1, state2)
          r1 = VaultReplicationState.parse(state1)
          r2 = VaultReplicationState.parse(state2)
          raise FormatError, "Can't compare replication states from different clusters." if r1.cluster != r2.cluster
          return 1 if r1.local_index >= r2.local_index && r1.replicated_index >= r2.replicated_index
          return -1 if r1.local_index <= r2.local_index && r1.replicated_index <= r2.replicated_index

          0
        end
      end

      # The replication states a client that enforces read-your-writes consistency has seen.
      class ReplicationStateCache
        # Vault's own are under 100 characters.
        MAX_STATE_LENGTH = 512

        def initialize(states = [])
          @lock = Mutex.new
          @states = states.dup.freeze
        end

        # Merges in response's X-Vault-Index, if it has one that parses.
        def record(response)
          state = VaultReplication.first_state(response[VaultReplication::INDEX_HEADER])
          return if state.nil? || state.empty? || state.length > MAX_STATE_LENGTH

          VaultReplicationState.parse(state)
          @lock.synchronize { @states = VaultReplication.merge_replication_states(@states, state).freeze }
        rescue FormatError
          nil
        end

        def snapshot = @lock.synchronize { @states }
        def clone = self.class.new(snapshot)
      end
    end
  end
end
