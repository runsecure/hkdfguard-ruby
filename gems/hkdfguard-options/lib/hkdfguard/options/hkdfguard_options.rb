# frozen_string_literal: true

module HkdfGuard
  module Options
    # The configuration KeyRingBuilder exposes, as plain data: the service name, the default
    # algorithm, where ephemeral keys live and how they rotate, and the key files and ephemeral keys
    # to register. It carries no behavior: the crypto provider factory and format provider a ring
    # needs still come from the caller, through the builder #apply_to fills in.
    #
    # Read it from configuration with .from_h, check it with #validate (or #validate!), then
    # #apply_to a KeyRingBuilder and build that.
    class HkdfGuardOptions
      # The longest rotation period, in whole hours: the longest a .NET timer supports.
      MAX_EPHEMERAL_KEY_ROTATION_HOURS = 1193
      # The longest retention: ten years, far beyond any process's lifetime. A larger value would be a
      # typo.
      MAX_EPHEMERAL_KEY_RETENTION_HOURS = 87_600

      ATTRIBUTES = {
        "ServiceName" => :service_name, "Algorithm" => :algorithm, "EphemeralKeyStorage" => :ephemeral_key_storage,
        "EphemeralKeyRotationHours" => :ephemeral_key_rotation_hours,
        "DisableEphemeralKeyRotation" => :disable_ephemeral_key_rotation,
        "EphemeralKeyRetentionHours" => :ephemeral_key_retention_hours, "KeyFiles" => :key_files,
        "EphemeralKeys" => :ephemeral_keys
      }.freeze
      KEY_FILE_ATTRIBUTES = { "Version" => :version, "Path" => :path, "Algorithm" => :algorithm }.freeze

      # The service whose KEK the key files (and native ephemeral keys) are wrapped under.
      attr_accessor :service_name
      # The ring's default algorithm (an AeadAlgorithm, its name, symbol or number); nil keeps
      # KeyRingBuilder's, AES-256-GCM.
      attr_accessor :algorithm
      # Where ephemeral keys live (an EphemeralKeyStorage, "Managed" or "Native"); nil keeps Managed.
      # Native needs service_name and a KEK for it on the host.
      attr_accessor :ephemeral_key_storage
      # Hours between scheduled ephemeral key rotations, 1 to MAX_EPHEMERAL_KEY_ROTATION_HOURS; nil
      # keeps 24. Applies only with ephemeral keys; can't be combined with
      # disable_ephemeral_key_rotation. While rotation is on, the highest ephemeral version must be
      # above every key file version, or the first rotation would replace the key file as current.
      attr_accessor :ephemeral_key_rotation_hours
      # True turns scheduled rotation off: the ephemeral key built at startup stays current until the
      # process restarts. Required when a key file version is above every ephemeral version.
      attr_accessor :disable_ephemeral_key_rotation
      # Hours a superseded ephemeral key stays registered for decryption after a rotation, 1 to
      # MAX_EPHEMERAL_KEY_RETENTION_HOURS; nil keeps 24.
      attr_accessor :ephemeral_key_retention_hours
      # KeyFileOptions: versions whose DEK the native library opens from a key file.
      attr_accessor :key_files
      # Versions whose key is generated fresh in memory on first use and never written anywhere.
      attr_accessor :ephemeral_keys

      def initialize(**attributes)
        @disable_ephemeral_key_rotation = false
        @key_files = []
        @ephemeral_keys = []
        attributes.each do |name, value|
          raise ArgumentError, "Unknown HkdfGuard option: #{name}." unless ATTRIBUTES.value?(name)

          public_send(:"#{name}=", value)
        end
      end

      # Options from a configuration Hash, as .NET's binder reads its section: keys in .NET's
      # PascalCase ("ServiceName", "KeyFiles") or Ruby's snake_case, as Strings or Symbols, ignoring
      # case; numbers and booleans as values or as their text (from ENV or YAML). Raises
      # ArgumentError for a value that can't be what its key needs.
      #
      # A key it doesn't know - a misspelling such as "EphemeralKeyStorag" - would leave its setting
      # at the default. With strict, it raises ArgumentError naming every such key, by its
      # configuration path ("KeyFiles:0:Pth"); use strict. Without it, as .NET's binder, it ignores
      # them, after a warning through logger (Diagnostics::Log, event 100) or, with no logger,
      # Kernel#warn.
      #
      # One option under two spellings ("Path" and "path") is refused the same way: with strict it
      # raises ArgumentError; without it, the first spelling counts, after a warning (event 101).
      #
      # The options may also be given as bare pairs, from_h(service_name: "svc"), which Ruby passes
      # as keywords; only a key named strict or logger can't be one of them.
      def self.from_h(hash = nil, strict: false, logger: nil, **pairs)
        hash = pairs if hash.nil? && !pairs.empty?
        raise ArgumentError, "HkdfGuard options must be read from a Hash." unless hash.is_a?(Hash)
        raise ArgumentError, "Pass the HkdfGuard options as one Hash." if !pairs.empty? && !hash.equal?(pairs)

        ignored = Ignored.new([], [])
        options = new.tap do |result|
          each_known(hash, ATTRIBUTES, ignored, "") do |attribute, name, value|
            result.public_send(:"#{attribute}=", convert(attribute, name, value, ignored))
          end
        end
        report_unknown(ignored.unknown, strict, logger)
        report_repeated(ignored.repeated, strict, logger)
        options
      end

      # The keys from_h ignores, by their configuration paths: those it doesn't know, and a second
      # spelling of one it was already given ("path (after Path)").
      Ignored = Struct.new(:unknown, :repeated)
      private_constant :Ignored

      # Yields each key of hash attributes knows, the first time; adds the others, prefixed, to ignored.
      def self.each_known(hash, attributes, ignored, prefix)
        lookup = attributes.flat_map do |name, attribute|
          [[name.downcase, attribute], [attribute.to_s, attribute]]
        end.to_h
        seen = {}
        hash.each do |key, value|
          attribute = lookup[key.to_s.downcase]
          next ignored.unknown << "#{prefix}#{key}" unless attribute
          next ignored.repeated << "#{prefix}#{key} (after #{prefix}#{seen[attribute]})" if seen.key?(attribute)

          seen[attribute] = key
          yield attribute, attributes.key(attribute), value
        end
      end
      private_class_method :each_known

      def self.report_unknown(unknown, strict, logger)
        return if unknown.empty?

        names = unknown.join(", ")
        if strict
          raise ArgumentError, "Unknown HkdfGuard option#{'s' if unknown.size > 1}: #{names}. Check the spelling: a " \
                               "setting under a key it doesn't know keeps its default."
        end
        return Diagnostics::Log.unknown_options_ignored(logger, names) if logger

        Kernel.warn("HkdfGuard: ignoring unknown option#{'s' if unknown.size > 1} #{names}; their settings keep " \
                    "their defaults. HkdfGuardOptions.from_h(hash, strict: true) refuses them.")
      end
      private_class_method :report_unknown

      def self.report_repeated(repeated, strict, logger)
        return if repeated.empty?

        names = repeated.join(", ")
        if strict
          raise ArgumentError, "HkdfGuard option#{'s' if repeated.size > 1} given twice, under two spellings: " \
                               "#{names}. Give each option once."
        end
        return Diagnostics::Log.repeated_options_ignored(logger, names) if logger

        Kernel.warn("HkdfGuard: ignoring #{repeated.size > 1 ? 'options' : 'an option'} given a second time under " \
                    "another spelling: #{names}; the first spelling's settings apply. HkdfGuardOptions.from_h(hash, " \
                    "strict: true) refuses them.")
      end
      private_class_method :report_repeated

      def self.convert(attribute, name, value, ignored)
        case attribute
        when :ephemeral_key_rotation_hours, :ephemeral_key_retention_hours then integer(name, value, nullable: true)
        when :disable_ephemeral_key_rotation then boolean(name, value)
        when :key_files then key_files(name, value, ignored)
        when :ephemeral_keys then list(name, value).map { |entry| integer(name, entry) }
        else value&.to_s
        end
      end
      private_class_method :convert

      # Each entry's unknown keys are named by its index: "KeyFiles:1:Pth".
      def self.key_files(name, value, ignored)
        list(name, value).each_with_index.map { |entry, i| key_file(entry, "#{name}:#{i}:", ignored) }
      end
      private_class_method :key_files

      def self.key_file(entry, prefix, ignored)
        raise ArgumentError, "Each of KeyFiles must be a Hash." unless entry.is_a?(Hash)

        KeyFileOptions.new.tap do |key_file|
          each_known(entry, KEY_FILE_ATTRIBUTES, ignored, prefix) do |attribute, name, value|
            key_file[attribute] = attribute == :version ? integer("KeyFiles:#{name}", value) : value&.to_s
          end
        end
      end
      private_class_method :key_file

      # A list, or - as .NET's configuration flattens one - a Hash of index to element.
      def self.list(name, value)
        case value
        when nil then []
        when Array then value
        when Hash then value.sort_by { |index, _| integer("#{name} index", index) }.map(&:last)
        else raise ArgumentError, "#{name} must be a list."
        end
      end
      private_class_method :list

      def self.integer(name, value, nullable: false)
        return nil if nullable && (value.nil? || value == "")
        return value if value.is_a?(Integer)

        Integer(value.to_s.strip, 10)
      rescue ArgumentError, TypeError
        raise ArgumentError, "#{name} must be a whole number: #{value.inspect}."
      end
      private_class_method :integer

      def self.boolean(name, value)
        return value if [true, false].include?(value)
        return false if value.nil? || value == ""

        { "true" => true, "false" => false }.fetch(value.to_s.strip.downcase) do
          raise ArgumentError, "#{name} must be true or false: #{value.inspect}."
        end
      end
      private_class_method :boolean

      # Settings that contradict each other: #apply_to refuses these too, since applied one after the
      # other the later would silently win.
      def conflicts
        return [] unless disable_ephemeral_key_rotation && !ephemeral_key_rotation_hours.nil?

        ["DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set: one turns rotation off, the " \
         "other schedules it."]
      end

      # Every reason these options can't build a ring, as .NET's HkdfGuardOptionsValidator words
      # them: empty when they can.
      def validate
        failures = []
        problem = Abstractions::ServiceNames.problem(service_name)
        failures << "ServiceName is invalid: #{problem}" if problem
        failures.concat(range_failures)
        failures.concat(conflicts)
        failures.concat(key_source_failures)
        failures.concat(key_file_failures)
        failures.concat(duplicate_version_failures)
        failures.concat(rotation_layout_failures)
      end

      # Raises ValidationError, listing every reason, unless the options are valid. Returns self.
      def validate!
        failures = validate
        raise ValidationError, failures unless failures.empty?

        self
      end

      # Copies these options onto builder: service name, default algorithm, ephemeral key storage,
      # rotation schedule and retention, every key file (with its algorithm) and every ephemeral key.
      # The caller still supplies the crypto provider and format providers and builds the ring.
      # Raises ArgumentError for settings that contradict each other (#conflicts); everything else
      # #validate checks is the builder's to refuse, here or at build. Returns builder.
      def apply_to(builder)
        raise ArgumentError, "A KeyRingBuilder is required." if builder.nil?

        conflict = conflicts.first
        raise ArgumentError, conflict if conflict

        builder.with_service_name(service_name) unless service_name.nil?
        builder.with_algorithm(algorithm) unless algorithm.nil?
        builder.with_ephemeral_key_storage(ephemeral_key_storage) unless ephemeral_key_storage.nil?
        unless ephemeral_key_rotation_hours.nil?
          builder.with_ephemeral_key_rotation(ephemeral_key_rotation_hours * 3600)
        end
        builder.without_ephemeral_key_rotation if disable_ephemeral_key_rotation
        unless ephemeral_key_retention_hours.nil?
          builder.with_ephemeral_key_retention(ephemeral_key_retention_hours * 3600)
        end
        key_files.each { |key_file| builder.with_key_file(key_file.version, key_file.path, key_file.algorithm) }
        ephemeral_keys.each { |version| builder.with_ephemeral_key(version) }
        builder
      end

      private

      def range_failures
        failures = []
        unless in_range?(ephemeral_key_rotation_hours, MAX_EPHEMERAL_KEY_ROTATION_HOURS)
          failures << "EphemeralKeyRotationHours must be between 1 and #{MAX_EPHEMERAL_KEY_ROTATION_HOURS}."
        end
        unless in_range?(ephemeral_key_retention_hours, MAX_EPHEMERAL_KEY_RETENTION_HOURS)
          failures << "EphemeralKeyRetentionHours must be between 1 and #{MAX_EPHEMERAL_KEY_RETENTION_HOURS}."
        end
        failures
      end

      def in_range?(hours, max) = hours.nil? || (hours.is_a?(Integer) && hours.between?(1, max))

      def key_source_failures
        failures = []
        failures << "At least one key file or ephemeral key is required." if key_files.empty? && ephemeral_keys.empty?
        if !key_files.empty? && service_name.nil?
          failures << "ServiceName is required with key files: it names the KEK they are wrapped under."
        end
        unless algorithm.nil? || Abstractions::AeadAlgorithm.valid?(algorithm)
          failures << "Algorithm must be Aes256Gcm or ChaCha20Poly1305."
        end
        unless ephemeral_key_storage.nil? || Abstractions::EphemeralKeyStorage.valid?(ephemeral_key_storage)
          failures << "EphemeralKeyStorage must be Managed or Native."
        end
        if native_storage? && !ephemeral_keys.empty? && service_name.nil?
          failures << "ServiceName is required with native ephemeral keys: it names the KEK they are wrapped under."
        end
        failures
      end

      def native_storage?
        !ephemeral_key_storage.nil? && Abstractions::EphemeralKeyStorage.valid?(ephemeral_key_storage) &&
          Abstractions::EphemeralKeyStorage.coerce(ephemeral_key_storage) == Abstractions::EphemeralKeyStorage::NATIVE
      end

      def key_file_failures
        key_files.flat_map do |key_file|
          failures = []
          failures << "KeyFiles version #{key_file.version} is missing a path." if key_file.path.to_s.strip.empty?
          unless key_file.algorithm.nil? || Abstractions::AeadAlgorithm.valid?(key_file.algorithm)
            failures << "KeyFiles version #{key_file.version} has an unknown algorithm; it must be Aes256Gcm or " \
                        "ChaCha20Poly1305."
          end
          failures
        end
      end

      def duplicate_version_failures
        versions = key_files.map(&:version) + ephemeral_keys
        versions.tally.select { |_, count| count > 1 }.keys.map do |version|
          "Version #{version} is registered more than once across KeyFiles/EphemeralKeys."
        end
      end

      # Each rotation adds its key at the current version + 1, so the first would take over from a key
      # file above every ephemeral version - KeyRingBuilder refuses that layout at build.
      def rotation_layout_failures
        return [] if disable_ephemeral_key_rotation || ephemeral_keys.empty? || key_files.empty?

        highest = key_files.map(&:version).max
        return [] unless highest > ephemeral_keys.max

        ["KeyFiles version #{highest} is above every ephemeral version, so the first scheduled rotation would " \
         "replace it as the current version and new values would be encrypted under a key that does not survive a " \
         "restart. Register an ephemeral key at a version above every key file, or set DisableEphemeralKeyRotation."]
      end
    end
  end
end
