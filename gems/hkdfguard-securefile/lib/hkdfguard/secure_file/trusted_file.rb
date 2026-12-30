# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # Reads a file only after its location passes the platform's checks (UnixChecks, WindowsChecks) -
    # symbolic-link, ownership and permission checks - with no rules about its contents: for secret
    # files, certificates and anything else that must come from where only the operating system's
    # administrators and KeyFileTrust principals could have put it. What the contents must look like
    # is the caller's to check.
    #
    # The caller says how large the file may be. At most one byte past that is read, whatever the file
    # reports as its length, so a wrong path (a log, a device) can't make it read without end; the
    # buffer is allocated at that size up front, so keep it close to the largest file expected.
    #
    # Keep trusted files on a local filesystem: on Linux and macOS one on a network filesystem, a virtual
    # machine's shared folder, a FUSE mount root or trust didn't make, or a macOS volume that ignores
    # ownership is refused, since the owners and modes shown there are someone else's to choose. Windows
    # refuses anything but a local fixed drive.
    #
    # Choose the path yourself - in configuration only an administrator can change - and never take it
    # from a user: the checks say whether the file at a path is trusted, not whether the path is the
    # right one. On Linux they can't tell a disk or disk image a desktop user has mounted (udisks, under
    # /run/media/<user> or /media/<user>) from the system's own: root made the mount, and the filesystem
    # shows the owners written on it, which whoever prepared the disk chose. So its files can show as
    # root's.
    #
    # On Linux and macOS a read takes no lock, so no other reader of the file can stop it being read.
    # Nor does it wait for a writer: replace a trusted file by renaming a complete new one over it, as
    # a file rewritten in place can be read half-written. On Windows any account that may read the file
    # can open it with no sharing, and every read then fails until it lets go: give read access to
    # trusted files to the service account and administrators only.
    module TrustedFile
      # The longest file .NET can read into one array; max_bytes must be below it.
      MAX_LENGTH = 0x7FFF_FFC7

      module_function

      # The contents of the file at path (absolute, or relative to the working directory), refused
      # unless only the operating system's administrators and trust could have written or replaced it,
      # or if it is longer than max_bytes.
      #
      # Without a block: the contents as a binary String, for contents that are not themselves secret
      # (a value encrypted elsewhere, a public certificate). With a block: the contents in a
      # SecretBuffer, yielded and then closed (zeroed) whether the block returns or raises - for
      # contents that are secret, such as a private key. The block must not keep the buffer; the
      # block's result is returned.
      #
      # Raises FileNotFoundError when the file doesn't exist; UnauthorizedAccessError when this account
      # may not read it or its location isn't trusted; InvalidDataError when it is longer than
      # max_bytes; IOError when it can't be read or, on Windows, another process has it open for writing;
      # ArgumentError for an empty path, a trust naming a principal that can't be trusted, or a
      # max_bytes that isn't positive; PlatformNotSupportedError off Windows, Linux and macOS.
      def read(path, trust, max_bytes, &)
        validate(path, trust, max_bytes)
        file = open_trusted(path, trust)
        begin
          read_contents(file, path, max_bytes, &)
        ensure
          file.close
        end
      end

      # Reads at most one byte past max_bytes from io, refusing a longer file; then as #read returns or
      # yields. The read buffer is wiped on every path but the one that returns it, in ensure rather
      # than a rescue: Timeout's default exception and Thread#kill aren't StandardErrors.
      def read_contents(io, path, max_bytes)
        buffer = String.new(capacity: max_bytes + 1, encoding: Encoding::BINARY)
        returned = false
        io.read(max_bytes + 1, buffer)
        if buffer.bytesize > max_bytes
          raise InvalidDataError, "'#{path}' is larger than #{max_bytes} bytes, the most it may be."
        end

        unless block_given?
          returned = true
          return buffer
        end

        contents = SecretBuffer.from(buffer)
        begin
          yield contents
        ensure
          contents.close
        end
      ensure
        ArrayUtility.zero_memory(buffer) unless returned
      end

      # Opens path for reading once the platform's checks have passed.
      # :nocov:
      def open_trusted(path, trust)
        case Native::Interop::Platform.current
        when :windows then open_windows(path, trust)
        when :mac_os, :linux then open_unix(path, trust)
        else raise PlatformNotSupportedError, "Trusted files are read on Windows, Linux and macOS only."
        end
      end
      # :nocov:

      # The working directory is already a resolved path; UnixChecks handles ".." itself.
      def open_unix(path, trust, system = UnixSystem.new)
        absolute = path.start_with?("/") ? path : File.join(Dir.pwd, path)
        system.open(UnixChecks.resolve_trusted(absolute, trust, system.method(:status), system.method(:read_link)),
                    path)
      end

      # The file through its own handle; the folders by path, which the final-path check ties to the
      # folders it was opened through, and which no untrusted principal can then change.
      def open_windows(path, trust, system = WindowsSystem.new)
        checks = WindowsChecks.new(system.method(:account_name))
        trusted = checks.trusted_principals(trust)
        full_path = system.full_path(path)
        checks.verify_path_form(full_path,
                                full_path.start_with?("\\\\", "//") ? "Network" : system.drive_type(full_path))
        file = system.open(full_path)
        begin
          checks.verify_final_path(full_path, system.final_path(file))
          checks.verify_trusted_only(system.file_security(file, full_path), full_path, full_path,
                                     WindowsChecks::GUARDED_RIGHTS, trusted)
          verify_windows_folders(checks, system, full_path, trusted)
          file
        rescue StandardError
          file.close
          raise
        end
      end

      def verify_windows_folders(checks, system, full_path, trusted)
        loader = Native::Interop::Windows::Loader
        folder = loader.parent_of(full_path)
        until folder.nil?
          parent = loader.parent_of(folder)
          if parent.nil?
            checks.verify_trusted_only(system.security(folder), full_path, folder, WindowsChecks::GUARDED_ROOT_RIGHTS,
                                       trusted)
            break
          end

          checks.verify_not_reparse_point(system.reparse_point?(folder), full_path, folder)
          checks.verify_trusted_only(system.security(folder), full_path, folder, WindowsChecks::GUARDED_RIGHTS, trusted)
          folder = parent
        end
      end
      private_class_method :verify_windows_folders

      def validate(path, trust, max_bytes)
        raise ArgumentError, "A path is required." if path.nil? || path.empty?
        raise ArgumentError, "A KeyFileTrust is required." unless trust.is_a?(KeyFileTrust)
        return if max_bytes.is_a?(Integer) && max_bytes.positive? && max_bytes < MAX_LENGTH

        raise ArgumentError, "max_bytes must be a positive Integer below #{MAX_LENGTH}."
      end
      private_class_method :validate
    end
  end
end
