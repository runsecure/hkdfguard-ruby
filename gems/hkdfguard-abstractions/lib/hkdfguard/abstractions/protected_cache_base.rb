# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # What every cache shares: a key ring to encrypt and decrypt through, a map of encrypted entries
    # by name, and the lookup logic. A lookup that misses calls #try_populate, which by default finds
    # nothing; a cache backed by a remote store overrides it to fetch the value and store it encrypted.
    #
    # Keys come from the ring, so the cache follows rotation: a value is encrypted under the ring's
    # current key when stored, and its entry records that version, which decryption uses.
    #
    # An entry under a version the ring has retired can never be decrypted again. A lookup that finds
    # one calls #try_evict_retired; a cache that can get the value again overrides it to drop the
    # entry, and the lookup carries on as a miss. By default the entry is kept and the lookup raises
    # KeyNotFoundError.
    #
    # Every entry is bound to its name: it is encrypted with AAD from the name (.aad_for) and decrypted
    # with the AAD of the name looked up, so a ciphertext under any other name fails authentication.
    #
    # Names match ignoring ASCII case only: "Item" and "ITEM" are one entry, "café" and "CAFÉ" two.
    # The AAD follows the same rule, so every spelling that reaches an entry authenticates against it.
    class ProtectedCacheBase
      include ProtectedReadOnlyCache

      # The prefix of every cache entry's AAD.
      AAD_PREFIX = "HkdfGuard.Cache:"
      EMPTY_VALUE = "An empty value cannot be cached: Decrypt reports a missing name as 0 bytes."

      # The AAD a value stored under name is bound to: the UTF-8 bytes of AAD_PREFIX + name, with
      # ASCII a-z upper-cased. Raises ArgumentError when name is nil or not valid UTF-8.
      def self.aad_for(name)
        raise ArgumentError, "name is required." if name.nil?

        AAD_PREFIX.b << Text.ascii_upcase_bytes(Text.strict_utf8(name, "name"))
      end

      def initialize(key_ring)
        raise ArgumentError, "key_ring is required." if key_ring.nil?

        @key_ring = key_ring
        @data = {}
        @data_lock = Mutex.new
      end

      # The text stored under name as a UTF-8 String the caller should wipe, or nil when there is
      # none. Raises KeyNotFoundError when its key was retired and the cache can't fetch it again.
      def decrypt(name)
        buffer = decrypt_bytes(name)
        return nil if buffer.nil?

        begin
          Plaintext.buffer_to_text(buffer)
        ensure
          buffer.close
        end
      end

      # The bytes stored under name as a new SecretBuffer the caller closes, or nil. Each call is a
      # decrypt span, counted in hkdfguard.cache.operations as "success", "not_found" or "error".
      def decrypt_bytes(name)
        Diagnostics::Telemetry::ROOT.in_span(Diagnostics::ActivityNames::Cache::DECRYPT) do |span|
          Diagnostics::Telemetry::ROOT.log_sensitive_operation(
            span, Diagnostics::ActivityNames::Cache::DECRYPT, Diagnostics::AttributeNames::NAME => name.to_s
          )
          entry = entry_for(name)
          plaintext = entry && decrypt_found(name, entry)
          record_decrypt(plaintext.nil? ? Diagnostics::Results::NOT_FOUND : Diagnostics::Results::SUCCESS)
          plaintext
        rescue StandardError
          record_decrypt(Diagnostics::Results::ERROR)
          raise
        end
      end

      # An upper bound on the bytes stored under name, or nil when there are none.
      def max_decrypted_length(name)
        entry = entry_for(name)
        entry && AeadValue.max_plaintext_length(entry.value.bytesize)
      end

      # The class alone: entries are keyed by name, which is logged only with sensitive logging on.
      def inspect = "#<#{self.class.name}>"
      alias to_s inspect

      protected

      attr_reader :key_ring

      # Called when name isn't in the map. Override to fetch its value, store it (#encrypt_entry and
      # #data_store, for this same name) and return true.
      def try_populate(_name) = false

      # Called when a lookup finds name's entry under a retired key version. Override to remove it
      # (data_remove(name, entry), so a replacement stored meanwhile is kept) and return true; the
      # lookup then goes on as a miss.
      def try_evict_retired(_name, _entry) = false

      # Called with the error when an entry the cache holds doesn't decrypt - an authentication failure,
      # or a key version the ring no longer holds - before it is raised. Override to log it. A failure
      # to fetch a missing name is #try_populate's own to log, so doesn't come here.
      def decrypt_failed(_error) = nil

      # Counts one lookup, with its Diagnostics::Results value. Override to count nothing, for a store
      # inside a cache that isn't counted.
      def record_decrypt(result)
        Diagnostics::CacheMetrics.record(Diagnostics::ActivityNames::Cache::DECRYPT, result)
      end

      def key_version_registered?(version) = !key_ring.try_get(version).nil?

      # Re-encrypts, under the ring's current key, every entry under an older version the ring still
      # holds, so it outlives that version's retirement. Call it when the ring rotates. Each entry is
      # replaced only if it is still the one read. Returns the errors of the entries that failed
      # (left as they were); empty when all succeeded.
      def re_encrypt_under_current_key
        current = current_version_or_nil
        return [] if current.nil?

        data_entries.each_with_object([]) do |(name, entry), failures|
          next if entry.key_version == current || !key_version_registered?(entry.key_version)

          begin
            data_replace(name, re_encrypt(name, entry), entry)
          rescue StandardError => e
            failures << e
          end
        end
      end

      # An entry holding plaintext (wiped) encrypted under the ring's current key, bound to name.
      def encrypt_entry(name, plaintext)
        Plaintext.consume(plaintext) do |bytes|
          raise ArgumentError, EMPTY_VALUE if bytes.empty?

          aad = self.class.aad_for(name)
          # Resolved on every call, so a value stored after a rotation uses the new key.
          version, key = key_ring.current
          KeyTrackingValue.new(key_version: version, value: key.encrypt(bytes, aad))
        end
      end

      # The map: thread-safe, keyed by name with ASCII case folded.

      def data_fetch(name)
        key = data_key(name)
        @data_lock.synchronize { @data[key] }
      end

      def data_store(name, entry)
        key = data_key(name)
        @data_lock.synchronize { @data[key] = entry }
      end

      # Stores entry unless name is there; true when it was stored.
      def data_add(name, entry)
        key = data_key(name)
        @data_lock.synchronize do
          next false if @data.key?(key)

          @data[key] = entry
          true
        end
      end

      # Replaces name's entry with entry if it is still expected; true when it was.
      def data_replace(name, entry, expected)
        key = data_key(name)
        @data_lock.synchronize do
          next false unless @data[key].equal?(expected)

          @data[key] = entry
          true
        end
      end

      # Removes name's entry - only if it is expected, when given. True when one was removed.
      def data_remove(name, expected = nil)
        key = data_key(name)
        @data_lock.synchronize do
          next false unless @data.key?(key) && (expected.nil? || @data[key].equal?(expected))

          @data.delete(key)
          true
        end
      end

      # A snapshot of the map as [folded name, entry] pairs.
      def data_entries = @data_lock.synchronize { @data.to_a }

      def data_size = @data_lock.synchronize { @data.size }

      private

      def data_key(name)
        raise ArgumentError, "name is required." if name.nil?

        bytes = Plaintext::BYTE_ENCODINGS.include?(name.encoding) ? name.b : name.encode(Encoding::UTF_8).b
        Text.ascii_upcase_bytes(bytes).freeze
      end

      def current_version_or_nil
        key_ring.current_version
      rescue InvalidOperationError
        nil
      end

      def entry_for(name)
        entry = data_fetch(name)
        entry = evicted_as_retired(name, entry) if entry
        return entry if entry

        try_populate(name) ? data_fetch(name) : nil
      end

      # entry, or nil when its key was retired and the cache dropped it - unless a concurrent lookup
      # already stored a live replacement, which is returned instead.
      def evicted_as_retired(name, entry)
        return entry if key_version_registered?(entry.key_version) || !try_evict_retired(name, entry)

        replacement = data_fetch(name)
        replacement && key_version_registered?(replacement.key_version) ? replacement : nil
      end

      def decrypt_found(name, entry)
        decrypt_entry(name, entry)
      rescue StandardError => e
        decrypt_failed(e)
        raise
      end

      def decrypt_entry(name, entry)
        key_ring.get(entry.key_version).decrypt(entry.value, self.class.aad_for(name))
      end

      def re_encrypt(name, entry)
        plaintext = decrypt_entry(name, entry)
        encrypt_entry(name, plaintext)
      ensure
        plaintext&.close
      end
    end
  end
end
