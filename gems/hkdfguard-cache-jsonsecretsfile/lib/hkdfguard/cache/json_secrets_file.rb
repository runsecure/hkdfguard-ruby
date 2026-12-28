# frozen_string_literal: true

require "json"
require "hkdfguard/cache"

module HkdfGuard
  module Cache
    # A read-only cache over one JSON file holding every secret, as a pipeline's
    # SecretPipelineWriter#write_json_secrets writes it: a single object whose members map each
    # secret's name to its value, already encrypted under the key ring and formatted
    # (enc::v<version>::<base64>). Nothing is read up front: the first lookup reads the whole file,
    # authenticates every value in it, and keeps them - still encrypted, exactly as the file holds
    # them - so every later lookup is served from memory without touching the disk.
    #
    # The file is read through SecureFile::TrustedFile. It is refused - UnauthorizedAccessError, and
    # nothing kept - unless it and every folder above it are owned, and modifiable, only by the
    # operating system's administrators and the principals the KeyFileTrust adds.
    #
    # Every value is bound to its name (ProtectedConfigurationPurpose.for(name), as
    # PipelineDataProtector#encrypt(value, name) writes it), and a value moved under any other name
    # fails authentication. The file is delivered as one, so it is loaded as one: a value that fails
    # authentication, or names a key version the ring doesn't hold, fails the whole load
    # (AuthenticationTagMismatchError, KeyNotFoundError) and nothing is kept, so the file is read
    # again on the next lookup.
    #
    # The file must be exactly that object - one member per secret, each name a valid
    # FilePerSecretCache name, no name twice ignoring case, each value a non-empty string - or it is
    # refused with InvalidDataError. Names are looked up ignoring ASCII case, as the values are bound;
    # any name that couldn't be one is reported missing (nil), so the cache can sit in a
    # ProtectedCacheCollection beside sources with other naming rules. A missing file reports every
    # secret missing, and isn't remembered. A file longer than the maximum given is refused with
    # InvalidDataError; any other failure to read it propagates.
    #
    # The values loaded are kept for the life of the instance: a file changed after it was loaded is
    # picked up by a new instance.
    #
    # Telemetry: each load of the file is a hkdfguard.cache.populate span, counted as "success",
    # "not_found" or "error"; with sensitive logging on, the file's path and each looked-up name
    # (never a value) are logged.
    class JsonSecretsFileReadOnlyCache
      include LoadedSecrets

      # The longest file read by default, in bytes: room for hundreds of formatted secrets.
      DEFAULT_MAX_FILE_LENGTH = 1024 * 1024
      # .NET's names for the JSON token a document starts with.
      TOKEN_NAMES = { Array => "StartArray", String => "String", Integer => "Number", Float => "Number",
                      TrueClass => "True", FalseClass => "False", NilClass => "Null" }.freeze

      # Collects an object's members in order, duplicates included, for the checks JSON.parse skips.
      class Members < Hash
        def pairs = @pairs ||= []

        def []=(name, value)
          pairs << [name, value]
          super
        end
      end
      private_constant :Members

      # The full path of the JSON file the secrets are read from.
      attr_reader :file_path

      # file_path: the file, absolute or relative to the working directory. trust: who besides
      # administrators is trusted to have written it and the folders above it. key_ring: supplies the
      # key each value names (the cache never closes keys). format_provider: parses each value.
      # max_file_length: the longest file read, in bytes; the read buffer is this large.
      # Raises ArgumentError for a missing or invalid argument, FileNotFoundError when the file
      # doesn't exist.
      def initialize(file_path, trust, key_ring, format_provider, max_file_length: DEFAULT_MAX_FILE_LENGTH)
        raise ArgumentError, "A file path is required." if file_path.nil? || file_path.empty?

        require_arguments(trust, key_ring, format_provider)
        unless max_file_length.is_a?(Integer) && max_file_length.positive?
          raise ArgumentError, "max_file_length must be a positive Integer."
        end

        @file_path = File.expand_path(file_path)
        unless File.file?(@file_path)
          raise FileNotFoundError.new("The secrets file '#{@file_path}' doesn't exist.", path: @file_path)
        end

        @trust = trust
        @key_ring = key_ring
        @format_provider = format_provider
        @max_file_length = max_file_length
        @loading = Mutex.new
        @values = nil
      end

      # The class alone: the cached values are keyed by secret name, which is logged only with
      # sensitive logging on.
      def inspect = "#<#{self.class.name}>"
      alias to_s inspect

      private

      # name's value, loading the file on the first lookup; nil when name couldn't be a secret's
      # name, the file is missing, or it holds no value for name.
      def value_for(name)
        raise ArgumentError, "A name is required." if name.nil?
        # Checked first: names are bound ignoring ASCII case only.
        return nil unless FilePerSecretCache.valid_name?(name)

        values = @values || load
        values&.[](name.upcase)
      end

      # Reads, parses and authenticates the whole file, keeping its values once every one passes;
      # nil when the file is missing. One load at a time.
      def load
        @loading.synchronize do
          # Another lookup may have loaded it while this one waited.
          @values || populate(@file_path) { load_file }
        end
      end

      def load_file
        contents = read
        return nil if contents.nil?

        values = parse(contents)
        values.each { |name, value| authenticate(name, value) }
        @values = values.freeze
      end

      def read
        SecureFile::TrustedFile.read(@file_path, @trust, @max_file_length)
      rescue FileNotFoundError
        nil
      end

      # The secrets object's members by upcased name, each value parsed but not yet authenticated.
      def parse(contents)
        document = parse_json(contents.force_encoding(Encoding::UTF_8))
        unless document.is_a?(Members)
          raise invalid("holds a #{TOKEN_NAMES.fetch(document.class)}, not an object of secrets")
        end

        document.pairs.each_with_object({}) do |(name, value), values|
          unless FilePerSecretCache.valid_name?(name)
            raise invalid(if LoggedNames.shown?
                            "names a secret '#{name}', which isn't a secret's name"
                          else
                            "has a member whose name isn't a secret's name"
                          end)
          end

          encrypted = value.is_a?(String) ? value.strip : ""
          raise invalid("holds no value for #{named(name)}: each must be a non-empty string") if encrypted.empty?

          parsed = @format_provider.parse(encrypted)
          raise invalid("names #{named(name)} more than once") if values.key?(name.upcase)

          values[name.upcase] = parsed
        end
      end

      def parse_json(text)
        raise invalid("isn't valid JSON: it isn't valid UTF-8") unless text.valid_encoding?

        JSON.parse(text, object_class: Members, allow_duplicate_key: true, allow_nan: false, max_nesting: 64)
      rescue JSON::ParserError => e
        raise invalid("isn't valid JSON: #{e.message}") if LoggedNames.shown?

        # The parser quotes the text around the error, which can be a secret's name; and so would the
        # cause, which a span records.
        where = e.message[/at line \d+ column \d+\z/]
        raise invalid(["isn't valid JSON", where].compact.join(" ")), cause: nil
      end

      # How a refusal names a member: a refused load is recorded on its span, and a secret's name only
      # with sensitive logging on (see LoggedNames).
      def named(name) = LoggedNames.shown? ? "'#{name}'" : "a secret"

      def invalid(problem) = InvalidDataError.new("The secrets file '#{@file_path}' #{problem}.")
    end
  end
end
