# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # Ruby has no interfaces, so each .NET interface is a module naming the methods an
    # implementation provides. Including one is documentation and gives the defaults .NET's default
    # interface methods give; every method without a default raises NotImplementedError until the
    # implementation defines it. Code that takes one of these accepts any object with the methods.
    #
    # Plaintext arguments follow HkdfGuard::Plaintext: a String or SecretBuffer, wiped by the call.

    # One AEAD key (.NET ICryptoProvider): turns plaintext into the value form and back. #close
    # releases the key; closing twice is harmless. Marshal refuses one (Unmarshallable).
    module CryptoProvider
      include Unmarshallable

      # The AeadAlgorithm this key is used with.
      def algorithm = raise(NotImplementedError, "#{self.class} must define algorithm")

      # The value form (an ASCII String) of plaintext, authenticated with aad (bytes; "" for none).
      def encrypt(plaintext, aad) = raise(NotImplementedError, "#{self.class} must define encrypt")

      # The plaintext in value, as a new SecretBuffer. Raises AuthenticationTagMismatchError when
      # value was altered, aad differs, or another key encrypted it.
      def decrypt(value, aad) = raise(NotImplementedError, "#{self.class} must define decrypt")

      # The value length for a plaintext of plaintext_length bytes.
      def value_length(plaintext_length) = AeadValue.length(plaintext_length)

      # An upper bound on the plaintext a value of value_length characters decrypts to.
      def max_plaintext_length(value_length) = AeadValue.max_plaintext_length(value_length)

      def close = raise(NotImplementedError, "#{self.class} must define close")
    end

    # Opens crypto providers (.NET ICryptoProviderFactory).
    module CryptoProviderFactory
      # The key in a key file, under the service's KEK.
      def open_key_file(service_name, key_file_path, algorithm)
        raise(NotImplementedError, "#{self.class} must define open_key_file")
      end

      # A new random key kept by the native library, under the service's KEK.
      def create_native_ephemeral(_service_name, _algorithm)
        raise PlatformNotSupportedError, "#{self.class} can't create native ephemeral keys."
      end

      # A new random key in managed memory, with no KEK.
      def create_ephemeral(algorithm) = raise(NotImplementedError, "#{self.class} must define create_ephemeral")
    end

    # A versioned key as a key ring hands it out (.NET IDataEncryptionKey).
    module DataEncryptionKey
      def algorithm = raise(NotImplementedError, "#{self.class} must define algorithm")

      # The value form of plaintext, with aad ("" for none).
      def encrypt(plaintext, aad = "") = raise(NotImplementedError, "#{self.class} must define encrypt")

      # The plaintext in value as a new SecretBuffer.
      def decrypt(value, aad = "") = raise(NotImplementedError, "#{self.class} must define decrypt")

      def value_length(plaintext_length) = AeadValue.length(plaintext_length)
    end

    # Encrypts text into, and decrypts it from, the stored form (.NET IDataProtector).
    module DataProtector
      # The stored form (enc::v<n>::<value>) of plaintext.
      def encrypt(plaintext) = raise(NotImplementedError, "#{self.class} must define encrypt")

      # The text in a stored value, as a UTF-8 String the caller should wipe.
      def decrypt(encrypted) = raise(NotImplementedError, "#{self.class} must define decrypt")

      # The plaintext in a stored value, as a new SecretBuffer.
      def decrypt_bytes(encrypted) = raise(NotImplementedError, "#{self.class} must define decrypt_bytes")

      # An upper bound on the bytes encrypted decrypts to.
      def max_decrypted_length(encrypted) = raise(NotImplementedError, "#{self.class} must define max_decrypted_length")
    end

    # The stored form: a key version and a value (.NET IEncryptedFormatProvider).
    module EncryptedFormatProvider
      # The stored form of value (the value form, as ASCII bytes) under key_version.
      def format(key_version, value) = raise(NotImplementedError, "#{self.class} must define format")

      # The KeyTrackingValue in encrypted. Raises FormatError when it isn't in this format.
      def parse(encrypted) = raise(NotImplementedError, "#{self.class} must define parse")

      def max_decrypted_length(encrypted) = raise(NotImplementedError, "#{self.class} must define max_decrypted_length")

      # Whether value is marked as encrypted in this format - whether a reader should try to
      # decrypt it rather than pass it through. False unless a provider says otherwise.
      def format_marker?(_value) = false
    end

    # The versioned keys values are encrypted under (.NET IKeyRing).
    module KeyRing
      def current_version = raise(NotImplementedError, "#{self.class} must define current_version")

      # [version, key] for the current key.
      def current = raise(NotImplementedError, "#{self.class} must define current")

      # The key for version. Raises KeyNotFoundError when there is none.
      def get(version) = raise(NotImplementedError, "#{self.class} must define get")

      # The key for version, or nil.
      def try_get(version)
        get(version)
      rescue KeyNotFoundError
        nil
      end

      # Calls block with the new current version after each rotation. A ring that never rotates
      # ignores it.
      def add_rotation_callback(&) = nil
    end

    # A cache read by name (.NET IProtectedReadOnlyCache).
    module ProtectedReadOnlyCache
      # The text stored under name as a UTF-8 String the caller should wipe, or nil when there is none.
      def decrypt(name) = raise(NotImplementedError, "#{self.class} must define decrypt")

      # The bytes stored under name as a new SecretBuffer, or nil when there are none.
      def decrypt_bytes(name) = raise(NotImplementedError, "#{self.class} must define decrypt_bytes")

      # An upper bound on the bytes stored under name, or nil when there are none.
      def max_decrypted_length(name) = raise(NotImplementedError, "#{self.class} must define max_decrypted_length")
    end

    # A cache written by name (.NET IProtectedCache).
    module ProtectedCache
      include ProtectedReadOnlyCache

      # Stores plaintext under name. Raises ArgumentError when name is already there.
      def add(name, plaintext) = raise(NotImplementedError, "#{self.class} must define add")

      # Stores plaintext under name, replacing what was there.
      def add_or_update(name, plaintext) = raise(NotImplementedError, "#{self.class} must define add_or_update")
    end

    # Encrypts the values a pipeline delivers, with the identifier each is stored under as AAD (.NET
    # IPipelineDataProtector).
    module PipelineDataProtector
      def key_version = raise(NotImplementedError, "#{self.class} must define key_version")
      def encrypt(plaintext, secret_identifier) = raise(NotImplementedError, "#{self.class} must define encrypt")
      def decrypt(encrypted, secret_identifier) = raise(NotImplementedError, "#{self.class} must define decrypt")
      def max_decrypted_length(encrypted) = raise(NotImplementedError, "#{self.class} must define max_decrypted_length")

      # The DEK as base64, in a SecretBuffer the caller closes.
      def key_as_base64 = raise(NotImplementedError, "#{self.class} must define key_as_base64")

      # Writes the DEK, as base64, to io.
      def write_dek(io) = raise(NotImplementedError, "#{self.class} must define write_dek")

      def close = raise(NotImplementedError, "#{self.class} must define close")
    end

    # Pulls secrets from a store and writes them encrypted (.NET ISecretPipelineWriter).
    module SecretPipelineWriter
      # The stored forms pulled, by identifier.
      def protected_secrets = raise(NotImplementedError, "#{self.class} must define protected_secrets")
      def pull_secrets = raise(NotImplementedError, "#{self.class} must define pull_secrets")

      def write_protected_secret_files(folder_path, replace_existing: true)
        raise(NotImplementedError, "#{self.class} must define write_protected_secret_files")
      end

      # Writes the stored forms as one JSON object to a path or an IO.
      def write_json_secrets(destination) = raise(NotImplementedError, "#{self.class} must define write_json_secrets")
      def close = raise(NotImplementedError, "#{self.class} must define close")
    end
  end
end
