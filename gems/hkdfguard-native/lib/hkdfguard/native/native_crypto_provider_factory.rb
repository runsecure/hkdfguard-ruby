# frozen_string_literal: true

module HkdfGuard
  module Native
    # The CryptoProviderFactory for a host with the native HkdfGuard library installed: key files and
    # native ephemeral keys open in the library's protected memory, and managed ephemeral keys come
    # from HkdfGuard::CryptoProvider::Managed. Pass it to KeyRingBuilder#with_crypto_provider_factory.
    #
    # Only the native library reads key files (spec D13): this class hands it the path and never
    # touches the file. Each key is opened with a probe that runs every check a first call would, so a
    # bad key fails the ring's build rather than its first encrypt.
    #
    # One DEK has one algorithm (spec §7.2). Within a process, every factory remembers the algorithm
    # each (service, key file) was first opened with, and refuses to open it under the other. The
    # guard is for configuration mistakes and compares the path as given (ignoring case on Windows
    # only): it can't tell that two paths name one file. Opening one DEK under both algorithms is no
    # cryptographic break: each algorithm's key is derived from the DEK separately.
    class NativeCryptoProviderFactory
      include Abstractions::CryptoProviderFactory

      C = Interop::NativeCapabilities

      @algorithm_by_key_file = {}
      @algorithm_gate = Mutex.new

      class << self
        # The algorithm key was first opened with: algorithm, unless another came first.
        def remember_algorithm(key, algorithm)
          @algorithm_gate.synchronize { @algorithm_by_key_file[key] ||= algorithm }
        end

        def remembered_algorithm(key) = @algorithm_gate.synchronize { @algorithm_by_key_file[key] }

        # Tests only: a factory over another native library (a fake), on another platform.
        def with_native(native, logger: nil, platform: Interop::Platform.current)
          factory = allocate
          factory.send(:setup, native, logger, platform)
          factory
        end
        private :with_native
      end

      # A path that names one place whatever the current directory and drive: absolute on Unix; a
      # drive and root ("C:\") or a UNC share ("\\server\share") on Windows.
      def self.fully_qualified?(path, platform)
        return path.start_with?("/") unless platform == :windows

        path.match?(%r{\A[A-Za-z]:[\\/]}) || path.match?(%r{\A[\\/]{2}[^\\/]})
      end

      # logger receives each native key's state changes (suspended, resumed, at its limits) and managed
      # ephemeral keys' budget warnings. The library is loaded, and verified, on first use.
      def initialize(logger: nil)
        setup(Interop::HkdfGuardNative, logger, Interop::Platform.current)
      end

      # Opens the key file's native session (with the §6.2 probe) and returns a provider bound to it.
      # Raises ArgumentError for a bad service name, algorithm or path (empty, with NUL, or not fully
      # qualified); PlatformNotSupportedError when the library lacks encrypt and decrypt, or can't use
      # the algorithm; InvalidOperationError when this key file was opened in this process under the
      # other algorithm; FileNotFoundError, UnauthorizedAccessError (unreadable, untrusted, or outside
      # the policy's key file roots) or InvalidDataError for the file; and the §11 CryptographicError
      # for any other refusal.
      def open_key_file(service_name, key_file_path, algorithm)
        Abstractions::ServiceNames.validate!(service_name)
        algorithm = Abstractions::AeadAlgorithm.coerce(algorithm)
        validate_path!(key_file_path)
        require_capability(C::AEAD, "encrypt and decrypt")

        map_key = algorithm_key(service_name, key_file_path)
        existing = self.class.remembered_algorithm(map_key)
        raise mixed_algorithms(service_name, key_file_path, existing, algorithm) if existing && existing != algorithm

        provider = NativeCryptoProvider.for_key_file(@native, service_name, key_file_path, algorithm, @logger)
        provider.open
        existing = self.class.remember_algorithm(map_key, algorithm)
        return provider if existing == algorithm

        provider.close
        raise mixed_algorithms(service_name, key_file_path, existing, algorithm)
      end

      # A new native ephemeral key (spec §8.5): a DEK the library generates and wraps under the
      # service's KEK, held as its payload in this process's memory only, and probed as a key file is.
      # Its session is released, and the payload wiped, when the provider is closed. Raises
      # ArgumentError for a bad service name or algorithm; PlatformNotSupportedError when the library
      # lacks wrapped keys or can't use the algorithm; and the §11 CryptographicError for no KEK, one
      # this identity can't use, the policy's max_wrapped_sessions reached, or any other refusal.
      def create_native_ephemeral(service_name, algorithm)
        Abstractions::ServiceNames.validate!(service_name)
        algorithm = Abstractions::AeadAlgorithm.coerce(algorithm)
        require_capability(C::WRAPPED, "native ephemeral keys (wrapped keys)")

        identity = NativeKeyIdentity.new(service_name: service_name, key_file_path: nil, algorithm: algorithm)
        result = @native.generate_and_wrap_dek(service_name)
        raise NativeErrors.map(result.status, :open, identity, @native) unless result.ok?
        if result.output.empty?
          raise CryptographicError,
                "#{identity}: the native library reported a payload of 0 bytes."
        end

        payload = SecretBuffer.from(result.output)
        provider = NativeCryptoProvider.for_wrapped_key(@native, service_name, payload, algorithm, @logger)
        opened = false
        begin
          provider.open
          opened = true
          provider
        ensure
          # Releases the session the probe may have opened, and wipes the payload, however open
          # unwinds: Timeout's default exception and Thread#kill aren't StandardErrors.
          provider.close unless opened
        end
      end

      # A managed in-memory key (HkdfGuard::CryptoProvider::Managed): needs no native library.
      def create_ephemeral(algorithm)
        CryptoProvider::Managed::InMemoryCryptoProvider.create(algorithm, logger: @logger)
      end

      private

      def setup(native, logger, platform)
        @native = native
        @logger = logger
        @platform = platform
      end

      def validate_path!(path)
        raise ArgumentError, "The key file path is required." if path.nil? || path.empty?
        raise ArgumentError, "The key file path contains NUL." if path.include?("\0")
        return if self.class.fully_qualified?(path, @platform)

        raise ArgumentError, "The key file path '#{path}' is not fully qualified."
      end

      def algorithm_key(service_name, path)
        key = "#{service_name}\0#{path}"
        @platform == :windows ? key.downcase(:fold) : key
      end

      def require_capability(capability, what)
        return if C.has?(@native.capabilities, capability)

        raise PlatformNotSupportedError,
              "The installed native HkdfGuard library does not support #{what}: it is older than 0.9.4, or " \
              "broken. Install hkdfguard 0.9.4 or later."
      end

      def mixed_algorithms(service_name, path, first, second)
        InvalidOperationError.new("Key file '#{path}' of service '#{service_name}' was opened in this process with " \
                                  "#{first}, and can't be opened with #{second}: a DEK has one algorithm for its " \
                                  "whole life.")
      end
    end
  end
end
