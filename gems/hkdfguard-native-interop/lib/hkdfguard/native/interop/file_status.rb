# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # The library isn't installed where it is loaded from (.NET's DllNotFoundException).
      class NativeLibraryNotFoundError < StandardError
        include HkdfGuard::Error
      end

      # What a Unix trust check needs of a path: owner, group, permission bits, type, and the
      # principals an extended ACL lets write it (macOS; nil where none was read). filesystem is the
      # SecureFile::UnixFilesystem it is on, where that was read and its owners can't be relied on.
      FileStatus = Data.define(:owner_id, :group_id, :permissions, :type, :acl_write_grants, :filesystem) do
        def initialize(owner_id:, group_id:, permissions:, type:, acl_write_grants: nil, filesystem: nil)
          super
        end

        def other_write? = permissions.anybits?(0o002)
        def group_write? = permissions.anybits?(0o020)
        def sticky? = permissions.anybits?(0o1000)

        # The status in File.lstat's terms.
        def self.from_stat(stat, acl_write_grants = nil)
          new(owner_id: stat.uid, group_id: stat.gid, permissions: stat.mode & 0o7777,
              type: type_of(stat), acl_write_grants: acl_write_grants)
        end

        def self.type_of(stat)
          case stat.ftype
          when "file" then :regular_file
          when "directory" then :directory
          when "link" then :symbolic_link
          else :other
          end
        end

        def self.describe(type)
          { symbolic_link: "symbolic link", directory: "directory", regular_file: "regular file" }.fetch(type,
                                                                                                         "special file")
        end
      end

      # A principal an extended ACL entry lets change a file.
      AclWriteGrant = Data.define(:group, :id) do
        def to_s
          return "an unresolvable principal" if self == AclWriteGrant::UNKNOWN

          group ? "group #{id}" : "uid #{id}"
        end
      end
      AclWriteGrant::UNKNOWN = AclWriteGrant.new(group: false, id: 0xFFFF_FFFF)

      # What identifies a file's content for a time-of-check, time-of-use comparison.
      FileIdentity = Data.define(:device, :inode, :size, :modified, :changed) do
        def self.from_stat(stat)
          new(device: stat.dev, inode: stat.ino, size: stat.size,
              modified: [stat.mtime.to_i, stat.mtime.nsec], changed: [stat.ctime.to_i, stat.ctime.nsec])
        end
      end

      # What a platform's loader loaded: the verified handle, its path, and its version
      # ("major.minor.patch") where the platform records one.
      LoadedLibrary = Data.define(:handle, :path, :version)
    end
  end
end
