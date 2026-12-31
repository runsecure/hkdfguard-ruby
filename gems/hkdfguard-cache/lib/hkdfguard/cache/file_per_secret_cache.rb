# frozen_string_literal: true

module HkdfGuard
  module Cache
    # A read-only cache over a folder holding one file per secret: the file named name holds that
    # secret's value, already encrypted under the key ring and formatted (enc::v<version>::<base64>).
    # Nothing is read up front: the first lookup of a name reads that one file, authenticates its
    # value, and keeps it - still encrypted, exactly as the file holds it - so every later lookup is
    # served from memory without touching the disk. Surrounding whitespace in a file, such as a
    # trailing newline, is ignored.
    #
    # Every file is read through SecureFile::TrustedFile. It is refused - UnauthorizedAccessError, and
    # not kept - unless it and every folder above it are owned, and modifiable, only by the operating
    # system's administrators and the principals the KeyFileTrust adds. Add the account that deploys
    # secrets, never the one the application runs as.
    #
    # Every value is bound to its name: it must be encrypted with the purpose
    # ProtectedConfigurationPurpose.for(name) - as PipelineDataProtector#encrypt(value, name) writes
    # it - and a file copied under any other name fails authentication (AuthenticationTagMismatchError)
    # when it is loaded. A file that fails isn't kept, so it is read again on the next lookup.
    #
    # A name is a file name: see .valid_name?, so it can never reach outside the folder. Any other
    # name, a missing file, a missing folder and an empty file are all reported missing (nil), so the
    # cache can sit in a ProtectedCacheCollection beside sources with other naming rules. A missing
    # secret isn't remembered. Names match ignoring ASCII case on every platform, as a value's binding
    # does: "DB-PASSWORD" finds the file db-password, on Linux too, and every spelling shares one kept
    # value. So a folder holding two files whose names differ only in case - possible on Linux - is
    # refused for that name with InvalidDataError: either would read as the other. A file longer than
    # MAX_FILE_LENGTH bytes is refused with InvalidDataError; any other failure to read it propagates.
    #
    # A value is kept for the life of the instance: a file changed after its secret was loaded is
    # picked up by a new instance. Each value decrypts with the key version it names.
    #
    # Telemetry: each file load is a hkdfguard.cache.populate span, counted as "success",
    # "not_found" or "error"; with sensitive logging on, the secret's name (never a value) is logged.
    class FilePerSecretCache
      include LoadedSecrets

      # The longest name a secret's file can have.
      MAX_NAME_LENGTH = 255
      # The longest file read, in bytes: room for a formatted secret of about 48 KB.
      MAX_FILE_LENGTH = 64 * 1024
      NAME_CHARACTERS = /\A[A-Za-z0-9_.-]+\z/
      DEVICE_NAMES = %w[CON PRN AUX NUL].freeze
      # How long, in seconds, a folder must have gone unchanged before a listing of it is kept: longer
      # than any filesystem's timestamps are coarse (FAT's are 2 seconds), so a change made just after
      # the listing always shows as a new time.
      SETTLED = 3
      private_constant :SETTLED

      # The full path of the folder the files are read from.
      attr_reader :folder_path

      # Whether name can be a secret's file name: 1 to MAX_NAME_LENGTH ASCII letters, digits, '-', '_'
      # and '.', neither starting nor ending with '.', and not one of Windows' reserved device names
      # (CON, PRN, AUX, NUL, COM0-COM9, LPT0-LPT9), with or without an extension, in any case. Windows
      # opens a device for those, and drops a trailing '.', so on any platform such a name would read
      # a different file than it names; refusing them everywhere keeps a name valid on every platform
      # a pipeline might write it for.
      def self.valid_name?(name)
        name.is_a?(String) && name.ascii_only? && name.length.between?(1, MAX_NAME_LENGTH) &&
          NAME_CHARACTERS.match?(name) && !name.start_with?(".") && !name.end_with?(".") && !device_name?(name)
      end

      # CON, PRN, AUX, NUL, COM0-9 and LPT0-9, as the whole name or before its first '.', in any case.
      def self.device_name?(name)
        stem = name.split(".", 2).first.upcase
        DEVICE_NAMES.include?(stem) || /\A(?:COM|LPT)\d\z/.match?(stem)
      end
      private_class_method :device_name?

      # folder_path: the folder, absolute or relative to the working directory. trust: who besides
      # administrators is trusted to have written it and its files. key_ring: supplies the key each
      # value names (the cache never closes keys). format_provider: parses each file's value.
      # Raises ArgumentError for a missing argument, FileNotFoundError when the folder doesn't exist.
      def initialize(folder_path, trust, key_ring, format_provider)
        raise ArgumentError, "A folder path is required." if folder_path.nil? || folder_path.empty?

        require_arguments(trust, key_ring, format_provider)
        @folder_path = File.expand_path(folder_path)
        unless Dir.exist?(@folder_path)
          raise FileNotFoundError.new("The secrets folder '#{@folder_path}' doesn't exist.", path: @folder_path)
        end

        @trust = trust
        @key_ring = key_ring
        @format_provider = format_provider
        # Each loaded secret's value as its file held it. By name in lower case, as the
        # binding ignores ASCII case: one entry for a file, however its name is spelled.
        @values = {}
        # The folder's file names by their lower case, and what the folder's status was when listed: see
        # #listing.
        @listing = nil
        @lock = Mutex.new
      end

      # The class alone: the cached values are keyed by secret name, which is logged only with
      # sensitive logging on.
      def inspect = "#<#{self.class.name}>"
      alias to_s inspect

      private

      # The kept value for name, loading it from its file on a miss; nil when name can't be a file
      # name or there is no value. Concurrent misses may each load the file; the first kept wins.
      def value_for(name)
        raise ArgumentError, "A name is required." if name.nil?

        return nil unless self.class.valid_name?(name)

        key = name.downcase(:ascii).freeze
        cached = @lock.synchronize { @values[key] }
        return cached if cached

        value = populate(name) { load(name) }
        value && @lock.synchronize { @values[key] ||= value }
      end

      def load(name)
        encrypted = read(name)
        return nil if encrypted.nil?

        value = @format_provider.parse(encrypted)
        authenticate(name, value)
        value
      end

      # The name, as the folder spells it, of the one entry whose name is name ignoring ASCII case; nil
      # when there is none, or no folder. Only names are listed here; whether the file is trusted is
      # for the read to decide.
      def file_for(name)
        entries = listing.fetch(name.downcase(:ascii).b, [])
        return entries.first if entries.length <= 1

        raise InvalidDataError, "The secrets folder holds more than one file with this name in different cases. A " \
                                "value is bound to its name ignoring case, so either would read as the other; " \
                                "remove all but one."
      rescue Errno::ENOENT
        nil
      end

      # The folder's names, grouped by their lower case. A name has to be looked for among all of them,
      # to match ignoring case and to notice two that differ only in case, so the listing is kept rather
      # than made again for every name that isn't there: until the folder's status changes, as it does
      # when a file is added, removed or renamed. A listing made while the folder was still changing
      # isn't kept, since a later change could leave the same time.
      def listing
        status = folder_status
        kept_status, kept = @lock.synchronize { @listing }
        return kept if kept && kept_status == status

        names = Dir.children(@folder_path).group_by { |entry| entry.b.downcase(:ascii) }
        now = Time.now
        if folder_status == status && status.last(2).all? { |time| time < now - SETTLED }
          @lock.synchronize { @listing = [status, names] }
        end
        names
      end

      # What identifies the folder and when it last changed. Its change time can't be set back by hand.
      def folder_status = File.stat(@folder_path).then { |stat| [stat.dev, stat.ino, stat.mtime, stat.ctime] }

      # The secret's formatted value from its trusted file, stripped; nil when the file or folder
      # doesn't exist, or the file is empty.
      def read(name)
        file = file_for(name)
        return nil if file.nil?

        contents = SecureFile::TrustedFile.read(File.join(@folder_path, file), @trust, MAX_FILE_LENGTH)
        text = contents.force_encoding(Encoding::UTF_8).scrub("\uFFFD").strip
        text.empty? ? nil : text
      rescue FileNotFoundError
        nil
      rescue StandardError => e
        # The file is named for the secret: a refusal quoting its path would name it in the log and
        # on the populate and decrypt spans.
        LoggedNames.raise_withheld(e, name)
      end
    end
  end
end
