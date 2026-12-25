# frozen_string_literal: true

module HkdfGuard
  module Cache
    # The default writable cache. Backed by a key ring: every #add / #add_or_update encrypts under the
    # ring's current key and records its version, and every lookup decrypts under the version the
    # entry recorded (see Abstractions::ProtectedCacheBase), so the cache follows key rotation while
    # values stored earlier stay readable. When the ring rotates, every value is re-encrypted under
    # the new key while the old one still decrypts, so values outlive the retirement of the key they
    # were stored under. #add refuses a name already there, even under concurrent callers. Nothing
    # here holds plaintext beyond a single call; the plaintext given is wiped.
    #
    # logger (optional, any Logger): a debug entry per value stored (with sensitive logging on) and an
    # error entry per failure, including each value that couldn't be decrypted, or re-encrypted after
    # a rotation, beside the spans and the hkdfguard.cache.operations counter.
    class ProtectedCache < Abstractions::ProtectedCacheBase
      include Abstractions::ProtectedCache

      Telemetry = Diagnostics::Telemetry::CACHE
      Names = Diagnostics::ActivityNames::Cache
      Attributes = Diagnostics::AttributeNames
      Results = Diagnostics::Results
      Log = Diagnostics::Log
      private_constant :Telemetry, :Names, :Attributes, :Results, :Log

      # key_ring: supplies the current key for every write and the recorded version's key for every
      # lookup, and calls back on rotation. Owned by the caller: the cache never closes keys.
      def initialize(key_ring, logger: nil)
        super(key_ring)
        @logger = logger
        # Held here because a ring may hold it only weakly: it lives exactly as long as this cache.
        @on_rotated = ->(_version) { re_encrypt_after_rotation }
        key_ring.add_rotation_callback(&@on_rotated)
      end

      # Stores plaintext (wiped) under name. Raises ArgumentError when name is already there, in any
      # ASCII case, or the value is empty.
      def add(name, plaintext)
        store(Names::ADD, name, plaintext) do |entry|
          unless data_add(name, entry)
            what = LoggedNames.shown? ? "the name '#{name}'" : "that name"
            raise ArgumentError, "An item with #{what} has already been added."
          end
        end
      end

      # Stores plaintext (wiped) under name, replacing what was there.
      def add_or_update(name, plaintext)
        store(Names::ADD_OR_UPDATE, name, plaintext) { |entry| data_store(name, entry) }
      end

      protected

      def decrypt_failed(error) = Log.operation_failed(@logger, Names::DECRYPT, error)

      private

      def store(operation, name, plaintext)
        Telemetry.in_span(operation) do |span|
          if Telemetry.enable_sensitive_logging
            details = { Attributes::NAME => name.to_s, Attributes::PLAINTEXT_LENGTH => Plaintext.bytesize(plaintext) }
            Telemetry.log_sensitive_operation(span, operation, details)
          end
          yield encrypt_entry(name, plaintext)
          # Only once it has: an entry that says "completed" must not precede the outcome.
          Log.sensitive_operation_logged(@logger, operation, name) if Telemetry.enable_sensitive_logging
          Diagnostics::CacheMetrics.record(operation, Results::SUCCESS)
          nil
        rescue StandardError => e
          Plaintext.wipe(plaintext)
          Log.operation_failed(@logger, operation, e)
          Diagnostics::CacheMetrics.record(operation, Results::ERROR)
          raise
        end
      end

      # A value that fails keeps its old key, and raises KeyNotFoundError once that key retires.
      def re_encrypt_after_rotation
        Telemetry.in_span(Names::RE_ENCRYPT) do |span|
          failures = re_encrypt_under_current_key
          failures.each do |failure|
            Diagnostics::ComponentTelemetry.record_exception(span, failure)
            Log.operation_failed(@logger, Names::RE_ENCRYPT, failure)
          end
          Diagnostics::CacheMetrics.record(Names::RE_ENCRYPT, failures.empty? ? Results::SUCCESS : Results::ERROR)
        end
      end
    end
  end
end
