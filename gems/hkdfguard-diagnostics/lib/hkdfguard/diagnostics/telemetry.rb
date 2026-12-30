# frozen_string_literal: true

module HkdfGuard
  module Diagnostics
    # One ComponentTelemetry per component. Root, Cache, DataProtection and EncryptedConfiguration
    # share one sensitive-logging flag; CryptoProviderManaged keeps its own.
    module Telemetry
      ROOT = ComponentTelemetry.new("HkdfGuard")
      CACHE = ComponentTelemetry.new("HkdfGuard.Cache", ROOT)
      DATA_PROTECTION = ComponentTelemetry.new("HkdfGuard.DataEncryptionKey", ROOT)
      ENCRYPTED_CONFIGURATION = ComponentTelemetry.new("HkdfGuard.EncryptedConfiguration", ROOT)
      CRYPTO_PROVIDER_MANAGED = ComponentTelemetry.new("HkdfGuard.CryptoProvider.Managed")
    end
  end
end
