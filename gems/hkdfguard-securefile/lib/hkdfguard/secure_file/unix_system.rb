# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # The Linux and macOS calls TrustedFile makes: lstat (with the extended ACL's write grants on
    # macOS, read by Native::Interop's macOS bindings), readlink, and an open that takes a shared lock.
    class UnixSystem
      def initialize(macos: Native::Interop::Platform.current == :mac_os, acl_reader: nil)
        @macos = macos
        @acl_reader = acl_reader
      end

      # path's FileStatus - of the path itself, never what a link points to - or nil when nothing is
      # there. Raises UnauthorizedAccessError when this account may not look, IOError for any other
      # failure.
      def status(path)
        stat = File.lstat(path)
        grants = @macos && !stat.symlink? ? acl_reader.acl_write_grants(path) : nil
        Native::Interop::FileStatus.from_stat(stat, grants)
      rescue Errno::ENOENT, Errno::ENOTDIR
        nil
      rescue Errno::EACCES
        raise UnauthorizedAccessError, "This account may not look up '#{path}' (EACCES)."
      rescue SystemCallError => e
        raise IOError, "Could not look up '#{path}' (errno #{e.errno})."
      end

      # A symbolic link's target, exactly as stored (possibly relative), or nil.
      def read_link(path)
        File.readlink(path)
      rescue SystemCallError
        nil
      end

      # Opens resolved - a path UnixChecks resolved, holding no symbolic link - for reading, with a
      # shared lock: refused while another process holds an exclusive one (writing it), and while it
      # is held no one can take an exclusive lock. path names the file in errors.
      def open(resolved, path)
        file = File.new(resolved, File::RDONLY | File::NOFOLLOW | File::BINARY)
        return file if file.flock(File::LOCK_SH | File::LOCK_NB)

        file.close
        raise IOError, "The process cannot access the file '#{path}' because it is being used by another process."
      rescue Errno::ENOENT, Errno::ENOTDIR
        raise FileNotFoundError.new("Could not find file '#{path}'.", path: path)
      rescue Errno::EACCES
        raise UnauthorizedAccessError, "Access to the path '#{path}' is denied."
      end

      private

      def acl_reader = @acl_reader ||= Native::Interop::MacOs::System.new
    end
  end
end
