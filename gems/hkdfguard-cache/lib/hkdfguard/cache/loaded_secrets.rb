# frozen_string_literal: true

module HkdfGuard
  module Cache
    # The lookups of a read-only cache that loads secrets, still encrypted, from trusted files
    # (FilePerSecretCache, JsonSecretsFileReadOnlyCache): each value is a KeyTrackingValue bound to
    # its name by the AAD of ProtectedConfigurationPurpose.for(name), as a pipeline writes it.
    # The including class defines #value_for(name) (the loaded value, or nil) and @key_ring.
    module LoadedSecrets
      include Abstractions::ProtectedReadOnlyCache

      # The secret's text, as a UTF-8 String the caller should wipe, or nil when there is none.
      def decrypt(name)
        buffer = decrypt_bytes(name)
        return nil if buffer.nil?

        begin
          Plaintext.buffer_to_text(buffer)
        ensure
          buffer.close
        end
      end

      # The secret's bytes, as a SecretBuffer the caller closes, or nil when there is none.
      def decrypt_bytes(name)
        telemetry.in_span(Diagnostics::ActivityNames::Cache::DECRYPT) do |span|
          telemetry.log_sensitive_operation(span, Diagnostics::ActivityNames::Cache::DECRYPT,
                                            Diagnostics::AttributeNames::NAME => name.to_s)
          value = value_for(name)
          value && decrypt_value(name, value)
        end
      end

      # An upper bound on the secret's bytes, or nil when there is none.
      def max_decrypted_length(name)
        value = value_for(name)
        value && Abstractions::AeadValue.max_plaintext_length(value.value.bytesize)
      end

      private

      def telemetry = Diagnostics::Telemetry::CACHE

      def decrypt_value(name, value)
        @key_ring.get(value.key_version).decrypt(value.value, Abstractions::ProtectedConfigurationPurpose.aad_for(name))
      end

      # Decrypts value once and wipes the result, so only a value that authenticates under name - and
      # a key version the ring holds - is ever kept.
      def authenticate(name, value)
        decrypt_value(name, value).close
      end

      # Runs a load of what the file(s) hold inside a populate span, counting it as "success",
      # "not_found" (the block returned nil) or "error".
      def populate(subject)
        telemetry.in_span(Diagnostics::ActivityNames::Cache::POPULATE) do |span|
          telemetry.log_sensitive_operation(span, Diagnostics::ActivityNames::Cache::POPULATE,
                                            Diagnostics::AttributeNames::NAME => subject)
          loaded = yield
          record(loaded.nil? ? Diagnostics::Results::NOT_FOUND : Diagnostics::Results::SUCCESS)
          loaded
        rescue StandardError
          record(Diagnostics::Results::ERROR)
          raise
        end
      end

      def record(result) = Diagnostics::CacheMetrics.record(Diagnostics::ActivityNames::Cache::POPULATE, result)

      def require_arguments(trust, key_ring, format_provider)
        raise ArgumentError, "A KeyFileTrust is required." unless trust.is_a?(SecureFile::KeyFileTrust)
        raise ArgumentError, "A key ring is required." if key_ring.nil?
        raise ArgumentError, "A format provider is required." if format_provider.nil?
      end
    end
  end
end
