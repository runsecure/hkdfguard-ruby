# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # A crypto provider factory with no native library: it mints managed ephemeral keys and nothing
      # else - for rings of ephemeral keys alone, such as protected in-memory caches, on any platform.
      # Key files and native ephemeral keys need HkdfGuard::Native's NativeCryptoProviderFactory,
      # which mints managed ephemeral keys too.
      class ManagedCryptoProviderFactory
        include Abstractions::CryptoProviderFactory

        # logger receives a warning when a key nears its encryption limit.
        def initialize(logger: nil)
          @logger = logger
        end

        # Always raises: only the native library reads key files.
        def open_key_file(_service_name, key_file_path, _algorithm)
          raise PlatformNotSupportedError,
                "Key file '#{key_file_path}' can't be opened: only the native library reads key files. " \
                "Use HkdfGuard::Native's NativeCryptoProviderFactory."
        end

        # Always raises: native ephemeral keys need the native library.
        def create_native_ephemeral(_service_name, _algorithm)
          raise PlatformNotSupportedError,
                "Native ephemeral keys need the native library. Use HkdfGuard::Native's " \
                "NativeCryptoProviderFactory, or EphemeralKeyStorage::MANAGED."
        end

        def create_ephemeral(algorithm) = InMemoryCryptoProvider.create(algorithm, logger: @logger)
      end
    end
  end
end
