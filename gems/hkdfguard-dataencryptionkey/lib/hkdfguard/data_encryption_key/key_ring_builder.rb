# frozen_string_literal: true

module HkdfGuard
  module DataEncryptionKey
    # Builds a KeyRing from key files and ephemeral keys. Every key's crypto provider comes from the
    # crypto provider factory: open_key_file once per key file, with the service name and the file's
    # full path, and create_ephemeral (or create_native_ephemeral, with EphemeralKeyStorage::NATIVE)
    # once per ephemeral version. Only the native library reads key files: this expands each path
    # and does nothing else with it. Every provider is wrapped in a DataEncryptionKey the ring owns.
    #
    # Each key has one algorithm: the ring's default (#with_algorithm, AES-256-GCM unless set) or
    # the one given for it. A value's key version decides its algorithm; switching algorithms means a
    # new version.
    #
    # Key files are rotated by deployment, not here: each release brings its own, at higher versions.
    # Ephemeral keys are rotated here: a ring with any adds a fresh one as its current version every
    # ephemeral_key_rotation_interval (24 hours unless set). As a rotation adds its key above the
    # current version, a rotating ring must have its highest ephemeral version above every key file:
    # #build refuses a key file above every ephemeral version unless rotation is off.
    #
    # Durations are in seconds.
    class KeyRingBuilder
      DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL = 24 * 60 * 60
      # Shorter buys no security: a native ephemeral key is made through the KEK.
      MIN_EPHEMERAL_KEY_ROTATION_INTERVAL = 60 * 60
      # The longest period a .NET timer supports, about 49.7 days, kept for parity.
      MAX_EPHEMERAL_KEY_ROTATION_INTERVAL = ((2**32) - 2)/1000r
      DEFAULT_EPHEMERAL_KEY_RETENTION = 24 * 60 * 60
      MIN_EPHEMERAL_KEY_RETENTION = 60

      AeadAlgorithm = Abstractions::AeadAlgorithm
      EphemeralKeyStorage = Abstractions::EphemeralKeyStorage

      attr_reader :service_name, :algorithm, :ephemeral_key_storage, :ephemeral_key_rotation_interval,
                  :ephemeral_key_retention

      def initialize
        @key_files = {}
        @ephemeral_keys = []
        @crypto_provider_factory = nil
        @format_provider = DefaultFormatProvider.new
        @logger = nil
        @service_name = nil
        @algorithm = AeadAlgorithm::AES_256_GCM
        @ephemeral_key_storage = EphemeralKeyStorage::MANAGED
        @ephemeral_key_rotation_interval = DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL
        @ephemeral_key_retention = DEFAULT_EPHEMERAL_KEY_RETENTION
      end

      # The ring's default algorithm, for every key registered without one of its own.
      def with_algorithm(algorithm)
        @algorithm = AeadAlgorithm.coerce(algorithm)
        self
      end

      # Where the ring's ephemeral keys live. MANAGED: a random DEK in process memory. NATIVE: a DEK
      # the native library generates and wraps under the service's KEK, never in Ruby's memory; it
      # needs #with_service_name, a factory that supports it, and a KEK for the service. There is no
      # fallback from one to the other.
      def with_ephemeral_key_storage(storage)
        @ephemeral_key_storage = EphemeralKeyStorage.coerce(storage)
        self
      end

      # How often the ring rotates its ephemeral key, in seconds: one hour to about 49.7 days.
      def with_ephemeral_key_rotation(interval)
        unless interval.is_a?(Numeric) &&
               interval.between?(MIN_EPHEMERAL_KEY_ROTATION_INTERVAL, MAX_EPHEMERAL_KEY_ROTATION_INTERVAL)
          raise ArgumentError, "The ephemeral key rotation interval must be between " \
                               "#{MIN_EPHEMERAL_KEY_ROTATION_INTERVAL} and " \
                               "#{MAX_EPHEMERAL_KEY_ROTATION_INTERVAL.to_f} seconds."
        end

        @ephemeral_key_rotation_interval = interval
        self
      end

      # Turns scheduled rotation off: the ephemeral key made at startup stays current until the
      # process restarts. Required for a ring whose highest key file is above every ephemeral version.
      def without_ephemeral_key_rotation
        @ephemeral_key_rotation_interval = nil
        self
      end

      # How long a superseded ephemeral key stays registered for decryption, in seconds (at least
      # 60). Then a rotation closes it, wiping its DEK, and removes it.
      def with_ephemeral_key_retention(retention)
        unless retention.is_a?(Numeric) && retention >= MIN_EPHEMERAL_KEY_RETENTION
          raise ArgumentError, "The ephemeral key retention must be at least #{MIN_EPHEMERAL_KEY_RETENTION} seconds."
        end

        @ephemeral_key_retention = retention
        self
      end

      # Receives an entry for every rotation and retirement, and an error for every failed one.
      def with_logger(logger)
        @logger = logger
        self
      end

      # The service whose KEK the key files (and native ephemeral keys) are under (ServiceNames rule).
      def with_service_name(service_name)
        @service_name = Abstractions::ServiceNames.validate!(service_name, "service_name").dup.freeze
        self
      end

      # The factory #build gets each key's provider from: HkdfGuard::Native's
      # NativeCryptoProviderFactory, or ManagedCryptoProviderFactory for ephemeral keys alone.
      def with_crypto_provider_factory(factory)
        @crypto_provider_factory = factory
        self
      end

      # The format provider of the ring's protectors; a DefaultFormatProvider unless set.
      def with_format_provider(format_provider)
        raise ArgumentError, "format_provider is required." if format_provider.nil?

        @format_provider = format_provider
        self
      end

      # Registers version as the DEK the native library opens from path at build. algorithm nil
      # takes the ring's default.
      def with_key_file(version, path, algorithm = nil)
        check_version(version)
        raise ArgumentError, "A key file path is required." if path.nil? || path.to_s.empty?
        raise ArgumentError, "A key file is already registered at version #{version}." if @key_files.key?(version)

        @key_files[version] = [path.to_s, algorithm && AeadAlgorithm.coerce(algorithm)]
        self
      end

      # Registers version as a DEK generated fresh at build, never written anywhere: it lives as long
      # as the ring. algorithm nil takes the ring's default; a rotation replacing it keeps it.
      def with_ephemeral_key(version, algorithm = nil)
        check_version(version)
        @ephemeral_keys << [version, algorithm && AeadAlgorithm.coerce(algorithm)]
        self
      end

      # Opens each key file and makes each ephemeral key through the factory, and returns the ring.
      # With a block, yields the ring and closes it afterwards, returning the block's result. Raises
      # InvalidOperationError for a configuration that can't be built; anything already made is
      # closed.
      def build
        ring = build_ring
        return ring unless block_given?

        begin
          yield ring
        ensure
          ring.close
        end
      end

      private

      # Tests only: any positive interval or retention, so rotation can be watched in milliseconds.
      def with_ephemeral_key_rotation_for_testing(interval)
        @ephemeral_key_rotation_interval = interval
        self
      end

      def with_ephemeral_key_retention_for_testing(retention)
        @ephemeral_key_retention = retention
        self
      end

      def check_version(version)
        return if version.is_a?(Integer) && KeyRing::INT32.cover?(version)

        raise ArgumentError, "The version must be a 32-bit Integer."
      end

      def build_ring
        check_buildable
        key_files = resolve_key_files
        check_rotation_layout
        ring = KeyRing.new(@format_provider)
        begin
          populate(ring, key_files)
        rescue StandardError
          ring.close
          raise
        end
        ring
      end

      def check_buildable
        if @crypto_provider_factory.nil?
          raise InvalidOperationError,
                "A crypto provider factory is required - call with_crypto_provider_factory first."
        end
        if @key_files.empty? && @ephemeral_keys.empty?
          raise InvalidOperationError,
                "At least one key file or ephemeral key is required - call with_key_file or with_ephemeral_key first."
        end
        if !@key_files.empty? && @service_name.nil?
          raise InvalidOperationError, "A service name is required with key files - call with_service_name first."
        end
        return unless native_ephemeral? && !@ephemeral_keys.empty? && @service_name.nil?

        raise InvalidOperationError,
              "A service name is required with native ephemeral keys - call with_service_name first."
      end

      # [[version, full path, algorithm]], refusing one file at two versions - by the full path as
      # given: only the native library looks at key files, so a link or a copy can't be seen here.
      def resolve_key_files
        versions_by_path = {}
        @key_files.keys.sort.map do |version|
          path, algorithm = @key_files[version]
          full_path = File.expand_path(path)
          path_key = Gem.win_platform? ? full_path.downcase : full_path
          if versions_by_path.key?(path_key)
            raise InvalidOperationError,
                  "Key file '#{full_path}' is registered at versions #{versions_by_path[path_key]} and #{version}; " \
                  "each key file holds one DEK and belongs at one version."
          end
          versions_by_path[path_key] = version
          [version, full_path, algorithm || @algorithm]
        end
      end

      # Each rotation adds its key at current + 1: with a key file above every ephemeral version, the
      # first would take over from it, and what was encrypted after would be lost on restart.
      def check_rotation_layout
        return if @ephemeral_keys.empty? || @ephemeral_key_rotation_interval.nil? || @key_files.empty?

        highest_key_file = @key_files.keys.max
        return unless highest_key_file > @ephemeral_keys.map(&:first).max

        raise InvalidOperationError,
              "Key file version #{highest_key_file} is above every ephemeral version, so the first scheduled " \
              "rotation would replace it as the current version and new values would be encrypted under a key " \
              "that does not survive a restart. Register the ephemeral key at a version above every key file, " \
              "or call without_ephemeral_key_rotation."
      end

      def populate(ring, key_files)
        factory = @crypto_provider_factory
        key_files.each do |version, full_path, algorithm|
          add_owned(ring, version, DataEncryptionKey.new(factory.open_key_file(@service_name, full_path, algorithm)))
        end
        return if @ephemeral_keys.empty?

        create_key = ephemeral_key_creator(factory)
        ring.send(:configure_ephemeral_key_creation, create_key, @logger)
        @ephemeral_keys.each do |version, algorithm|
          key = create_key.call(algorithm || @algorithm)
          add_owned(ring, version, key)
          ring.send(:track_ephemeral_key, version, key)
        end
        # Retention applies with or without the schedule: an early rotation supersedes keys too.
        ring.send(:configure_ephemeral_key_retention, @ephemeral_key_retention, @ephemeral_keys.map(&:first))
        ring.send(:start_ephemeral_key_rotation, @ephemeral_key_rotation_interval) if @ephemeral_key_rotation_interval
      end

      # Every ephemeral key, at build and at each rotation, is made here.
      def ephemeral_key_creator(factory)
        native = native_ephemeral?
        service_name = @service_name
        lambda do |algorithm|
          provider = if native
                       factory.create_native_ephemeral(service_name,
                                                       algorithm)
                     else
                       factory.create_ephemeral(algorithm)
                     end
          DataEncryptionKey.new(provider)
        end
      end

      def native_ephemeral? = @ephemeral_key_storage == EphemeralKeyStorage::NATIVE

      def add_owned(ring, version, key)
        ring.add(version, key)
      rescue StandardError
        key.close
        raise
      end
    end
  end
end
