# frozen_string_literal: true

module HkdfGuard
  module Diagnostics
    # Span names, in OpenTelemetry semantic-convention style. Identical in every port.
    module ActivityNames
      module Cache
        ADD = "hkdfguard.cache.add"
        ADD_OR_UPDATE = "hkdfguard.cache.add_or_update"
        DECRYPT = "hkdfguard.cache.decrypt"
        POPULATE = "hkdfguard.cache.populate"
        RE_ENCRYPT = "hkdfguard.cache.re_encrypt"
      end

      module DataProtection
        PROTECTOR_ENCRYPT = "hkdfguard.data_protection.protector.encrypt"
        PROTECTOR_DECRYPT = "hkdfguard.data_protection.protector.decrypt"
        KEY_WRAPPED_KEY_ENCRYPT = "hkdfguard.data_protection.key_wrapped_key.encrypt"
        KEY_WRAPPED_KEY_DECRYPT = "hkdfguard.data_protection.key_wrapped_key.decrypt"
        EPHEMERAL_KEY_INITIALIZE = "hkdfguard.data_protection.ephemeral_key.initialize"
        KEY_RING_ADD = "hkdfguard.data_protection.key_ring.add"
        KEY_RING_GET = "hkdfguard.data_protection.key_ring.get"
        KEY_RING_GET_CURRENT = "hkdfguard.data_protection.key_ring.get_current"
        KEY_RING_ROTATE_EPHEMERAL = "hkdfguard.data_protection.key_ring.rotate_ephemeral"
        FORMAT_PROVIDER_FORMAT = "hkdfguard.data_protection.format.format"
        FORMAT_PROVIDER_PARSE = "hkdfguard.data_protection.format.parse"
        FORMAT_PROVIDER_GET_MAX_DECRYPTED_LENGTH = "hkdfguard.data_protection.format.get_max_decrypted_length"
      end

      module CryptoProviderManaged
        ENCRYPT = "hkdfguard.crypto_provider_managed.encrypt"
        DECRYPT = "hkdfguard.crypto_provider_managed.decrypt"
      end

      module EncryptedConfiguration
        DECRYPT = "hkdfguard.encrypted_configuration.decrypt"
      end
    end

    # Span and event attribute keys. Never carries key, plaintext or ciphertext bytes.
    module AttributeNames
      NAME = "hkdfguard.name"
      PLAINTEXT_LENGTH = "hkdfguard.plaintext_length"
      CIPHERTEXT_LENGTH = "hkdfguard.ciphertext_length"
      ENCRYPTED_LENGTH = "hkdfguard.encrypted_length"
      AAD_LENGTH = "hkdfguard.aad_length"
      VALUE_LENGTH = "hkdfguard.value_length"
      KEY_VERSION = "hkdfguard.key_version"
      KEY_RING_BECAME_CURRENT = "hkdfguard.key_ring.became_current"
      OPERATION_NAME = "hkdfguard.operation.name"
      RESULT = "hkdfguard.result"
      ENCRYPTION_COUNT = "hkdfguard.encryption_count"
      ENCRYPTION_LIMIT = "hkdfguard.encryption_limit"
      ALGORITHM = "hkdfguard.algorithm"
      TRIGGER = "hkdfguard.trigger"
    end

    # Span event names.
    module EventNames
      SENSITIVE_OPERATION = "hkdfguard.sensitive_operation"
      ENCRYPTION_BUDGET_WARNING = "hkdfguard.encryption_budget_warning"
    end

    # Metric instrument names.
    module MetricNames
      module Cache
        OPERATIONS = "hkdfguard.cache.operations"
      end
    end

    # Values of AttributeNames::RESULT.
    module Results
      SUCCESS = "success"
      ERROR = "error"
      NOT_FOUND = "not_found"
    end
  end
end
