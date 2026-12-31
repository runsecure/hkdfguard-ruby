# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # The Linux and macOS calls TrustedFile makes: lstat (with the extended ACL's write grants: on
    # macOS read by Native::Interop's macOS bindings, on Linux the POSIX ACL's, read when the group
    # write bit is set) and statfs, readlink, and open.
    class UnixSystem
      def initialize(macos: Native::Interop::Platform.current == :mac_os, acl_reader: nil,
                     linux: Native::Interop::Platform.current == :linux, posix_acl_reader: nil,
                     filesystem_reader: UnixFilesystem::Reader.new)
        @macos = macos
        @acl_reader = acl_reader
        @linux = linux
        @posix_acl_reader = posix_acl_reader
        @filesystem_reader = filesystem_reader
      end

      # path's FileStatus - of the path itself, never what a link points to - or nil when nothing is
      # there. Raises UnauthorizedAccessError when this account may not look, IOError for any other
      # failure.
      def status(path)
        stat = File.lstat(path)
        status = Native::Interop::FileStatus.from_stat(stat, write_grants(path, stat))
        # statfs would follow a link, which is stored in a directory that is itself checked.
        stat.symlink? ? status : status.with(filesystem: @filesystem_reader.filesystem_of(path, stat))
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

      # Opens resolved - a path UnixChecks resolved, holding no symbolic link - for reading. It takes no
      # lock: flock needs only a descriptor open for reading, so anyone who may read the file could hold
      # an exclusive one and stop every read. path names the file in errors, which carry no cause: the
      # system's own error names resolved. Raises FileNotFoundError, UnauthorizedAccessError, or IOError
      # for any other failure, such as a link swapped in after the checks (ELOOP).
      def open(resolved, path)
        File.new(resolved, File::RDONLY | File::NOFOLLOW | File::BINARY)
      rescue Errno::ENOENT, Errno::ENOTDIR
        raise FileNotFoundError.new("Could not find file '#{path}'.", path: path), cause: nil
      rescue Errno::EACCES
        raise UnauthorizedAccessError, "Access to the path '#{path}' is denied.", cause: nil
      rescue SystemCallError => e
        raise IOError, "Could not open '#{path}' (errno #{e.errno}).", cause: nil
      end

      private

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
