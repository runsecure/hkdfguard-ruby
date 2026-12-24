# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # The Linux and macOS calls TrustedFile makes: lstat (with the extended ACL's write grants: on
    # macOS read by Native::Interop's macOS bindings, on Linux the POSIX ACL's, read when the group
    # write bit is set), readlink, and an open that takes a shared lock.
    class UnixSystem
      # How often, and how far apart in seconds, a shared lock is tried before the file is refused as
      # in use. flock needs only a descriptor open for reading, so anyone who can read the file can
      # hold an exclusive lock; a writer's lock is short, so a lock held past this is refused.
      LOCK_ATTEMPTS = 10
      LOCK_INTERVAL = 0.05

      def initialize(macos: Native::Interop::Platform.current == :mac_os, acl_reader: nil,
                     linux: Native::Interop::Platform.current == :linux, posix_acl_reader: nil, sleeper: method(:sleep))
        @macos = macos
        @acl_reader = acl_reader
        @linux = linux
        @posix_acl_reader = posix_acl_reader
        @sleeper = sleeper
      end

      # path's FileStatus - of the path itself, never what a link points to - or nil when nothing is
      # there. Raises UnauthorizedAccessError when this account may not look, IOError for any other
      # failure.
      def status(path)
        stat = File.lstat(path)
        Native::Interop::FileStatus.from_stat(stat, write_grants(path, stat))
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
      # shared lock: while another process holds an exclusive one (writing it), it is tried again
      # LOCK_ATTEMPTS times, LOCK_INTERVAL apart, then refused; while it is held no one can take an
      # exclusive lock. path names the file in errors, which carry no cause: the system's own error
      # names resolved. Raises FileNotFoundError, UnauthorizedAccessError, or IOError for any other
      # failure, such as a link swapped in after the checks (ELOOP). The file is closed on every path
      # that doesn't return it locked.
      def open(resolved, path)
        file = File.new(resolved, File::RDONLY | File::NOFOLLOW | File::BINARY)
        locked = false
        begin
          locked = lock_shared(file, path)
        ensure
          file.close unless locked
        end
        return file if locked

        raise IOError, "The process cannot access the file '#{path}' because it is being used by another process."
      rescue Errno::ENOENT, Errno::ENOTDIR
        raise FileNotFoundError.new("Could not find file '#{path}'.", path: path), cause: nil
      rescue Errno::EACCES
        raise UnauthorizedAccessError, "Access to the path '#{path}' is denied.", cause: nil
      rescue SystemCallError => e
        raise IOError, "Could not open '#{path}' (errno #{e.errno}).", cause: nil
      end

      private

      # True once file holds a shared lock; false when an exclusive one outlasted every attempt.
      def lock_shared(file, path)
        LOCK_ATTEMPTS.times do |attempt|
          return true if file.flock(File::LOCK_SH | File::LOCK_NB)

          @sleeper.call(LOCK_INTERVAL) if attempt < LOCK_ATTEMPTS - 1
        end
        false
      rescue SystemCallError => e
        raise IOError, "Could not lock '#{path}' (errno #{e.errno}).", cause: nil
      end

      # The extended ACL's write grants, nil where none are read. On Linux a named entry can only
      # write when the mask, which the group bits show, has write; without it nothing is read.
      def write_grants(path, stat)
        return nil if stat.symlink?
        return acl_reader.acl_write_grants(path) if @macos
        return nil unless @linux && stat.mode.anybits?(0o020)

        PosixAcl.write_grants(posix_acl_reader.access_acl(path), path)
      end

      def acl_reader = @acl_reader ||= Native::Interop::MacOs::System.new
      def posix_acl_reader = @posix_acl_reader ||= PosixAcl::Reader.new
    end
  end
end
