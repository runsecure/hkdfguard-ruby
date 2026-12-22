# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # Linux's POSIX access ACL, as the system.posix_acl_access extended attribute holds it: a 4-byte
    # version (2), then 8-byte entries of tag (16 bits), permissions (16 bits) and id (32 bits), all
    # little-endian. A named user or group entry shows in the mode bits only as group write, so
    # without reading it a trusted group's write bit would hide anyone the ACL lets write.
    #
    # The default ACL (system.posix_acl_default) isn't read: it lets no one change the directory
    # itself, only seeds the ACL of what is created in it later, and each of those is checked by its
    # own access ACL when a path runs through it.
    module PosixAcl
      VERSION = 2
      USER = 0x02
      GROUP = 0x08
      MASK = 0x10
      WRITE = 0x02
      ENTRY_SIZE = 8

      module_function

      # The Native::Interop::AclWriteGrants of the named user and group entries that may write - their
      # own write bit and the mask's both set - given the attribute's bytes (nil: there is none, so
      # only the mode bits apply). path names the file in errors.
      def write_grants(bytes, path)
        return [] if bytes.nil?

        body = bytes.b.byteslice(4..)
        unless bytes.bytesize >= 4 && bytes.unpack1("V") == VERSION && (body.bytesize % ENTRY_SIZE).zero?
          raise IOError, "Could not read the access control list of '#{path}': it isn't a version #{VERSION} " \
                         "POSIX ACL."
        end

        entries = body.unpack("vvV" * (body.bytesize / ENTRY_SIZE)).each_slice(3).to_a
        mask = entries.find { |tag, _, _| tag == MASK }
        return [] if mask && !mask[1].anybits?(WRITE)

        entries.filter_map do |tag, permissions, id|
          next unless [USER, GROUP].include?(tag) && permissions.anybits?(WRITE)

          Native::Interop::AclWriteGrant.new(group: tag == GROUP, id: id)
        end
      end

      # Reads a path's system.posix_acl_access with lgetxattr, from the C library this process
      # already runs on. Linux only, so no other platform's coverage counts it.
      # :nocov:
      class Reader
        NAME = "system.posix_acl_access"
        ENODATA = 61
        ERANGE = 34
        # EOPNOTSUPP: a file system that keeps no ACLs, where the mode bits are the whole story.
        EOPNOTSUPP = 95
        P = Fiddle::TYPE_VOIDP
        SIZE = Fiddle::TYPE_SIZE_T
        SSIZE = Fiddle::TYPE_SSIZE_T

        # The attribute's bytes, or nil when the file has none. Raises IOError when it can't be read.
        def access_acl(path)
          3.times do
            size = lgetxattr.call(path, NAME, nil, 0)
            return failed(path) if size.negative?

            buffer = Fiddle::Pointer.malloc([size, 1].max, Fiddle::RUBY_FREE)
            read = lgetxattr.call(path, NAME, buffer, size)
            return buffer[0, read] unless read.negative?
            return failed(path) unless Fiddle.last_error == ERANGE
          end
          raise IOError, "Could not read the access control list of '#{path}': it kept changing size."
        end

        private

        def failed(path)
          return nil if [ENODATA, EOPNOTSUPP].include?(Fiddle.last_error)

          raise IOError, "Could not read the access control list of '#{path}' (errno #{Fiddle.last_error})."
        end

        def lgetxattr
          @lgetxattr ||= Fiddle::Function.new(Fiddle::Handle::DEFAULT["lgetxattr"], [P, P, P, SIZE], SSIZE)
        end
      end
      # :nocov:
    end
  end
end
