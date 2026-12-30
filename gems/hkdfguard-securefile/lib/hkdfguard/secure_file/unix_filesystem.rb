# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # The filesystem a path is on, where its owners and modes can't be relied on; nil stands for one
    # where they can, which this machine's kernel stores and enforces. kind:
    # - :network - another machine (a file server, or a virtual machine's host) holds the files, and
    #   decides who may write them whatever lstat shows here;
    # - :owners_ignored - a macOS volume mounted with ownership ignored, where whoever asks is treated
    #   as each file's owner;
    # - :user_mounted - a FUSE filesystem, whose daemon makes up every owner, mode and file, or a macOS
    #   volume an ordinary user mounted, such as a disk image. mounted_by is that user's id, or nil
    #   when it couldn't be found.
    # name is the filesystem's type, for messages.
    UnixFilesystem = Data.define(:kind, :name, :mounted_by) do
      def initialize(kind:, name:, mounted_by: nil)
        super
      end

      # statfs's f_type for a Linux filesystem: nil for a reliable one. For FUSE, the block gives the
      # id of the user who mounted it, or nil.
      def self.from_linux(magic)
        return new(kind: :user_mounted, name: "fuse", mounted_by: yield) if magic == UnixFilesystem::FUSE_MAGIC

        name = UnixFilesystem::LINUX_NETWORK[magic]
        name && new(kind: :network, name: name)
      end

      # The user_id option of the FUSE mount whose device is major:minor, in the text of
      # /proc/self/mountinfo; nil when no FUSE mount has that device, or it names no user (virtiofs,
      # a virtual machine host's folder, reports FUSE's magic number but isn't a FUSE mount there).
      def self.fuse_mount_user(mountinfo, major, minor)
        mountinfo.b.each_line(chomp: true) do |line|
          # "36 35 0:42 / /mnt rw,nosuid shared:1 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000"
          mount, superblock = line.split(" - ", 2).map(&:split)
          next if superblock.nil? || mount[2] != "#{major}:#{minor}" || !superblock.first.to_s.start_with?("fuse")

          return superblock[2].to_s[/(?:\A|,)user_id=(\d+)(?:,|\z)/, 1]&.to_i
        end
        nil
      end

      # macOS statfs's f_flags, f_fstypename and f_owner (who mounted it): nil for a reliable one.
      def self.from_mac_os(flags, name, owner)
        if flags.nobits?(UnixFilesystem::MNT_LOCAL) then new(kind: :network, name: name)
        elsif flags.anybits?(UnixFilesystem::MNT_IGNORE_OWNERSHIP) then new(kind: :owners_ignored, name: name)
        elsif !owner.zero? then new(kind: :user_mounted, name: name, mounted_by: owner)
        end
      end
    end

    # FUSE_SUPER_MAGIC (linux/magic.h).
    UnixFilesystem::FUSE_MAGIC = 0x65735546

    # The statfs f_type (linux/magic.h, and the out-of-tree drivers' own) of filesystems whose files
    # another machine holds or may write - network filesystems, cluster filesystems on a shared disk,
    # and a virtual machine host's folders. Any type not listed counts as local. Docker Desktop's bind
    # mounts ("fakeowner", 0x6a656a63) are left out on purpose, as in the Node port: that is how a
    # developer mounts files into a container.
    UnixFilesystem::LINUX_NETWORK = {
      0x6969 => "nfs", 0x517b => "smb", 0xff534d42 => "cifs", 0xfe534d42 => "smb2", 0x01021997 => "9p",
      0x00c36400 => "ceph", 0x5346414f => "afs", 0x6b414653 => "afs", 0x73757245 => "coda", 0x564c => "ncp",
      0x0bd00bd0 => "lustre", 0x47504653 => "gpfs", 0x786f4256 => "vboxsf", 0xbacbacbc => "vmhgfs",
      0x19830326 => "beegfs", 0x7461636f => "ocfs2", 0x01161970 => "gfs2", 0x20030528 => "orangefs",
      0xaad7aaea => "panfs", 0xbeefdead => "snfs", 0x61636673 => "acfs", 0x013111a8 => "ibrix",
      0x7c7c6673 => "prl_fs"
    }.freeze

    # sys/mount.h.
    UnixFilesystem::MNT_LOCAL = 0x0000_1000
    UnixFilesystem::MNT_IGNORE_OWNERSHIP = 0x0020_0000

    # :nocov:
    class UnixFilesystem
      # statfs, from the C library this process already runs on. It follows a symbolic link, so it is
      # asked only about paths that aren't one. Runs only on its own platform, so no coverage counts it.
      class Reader
        # Larger than struct statfs on either system (120 bytes on 64-bit Linux, 2168 on macOS).
        BUFFER_SIZE = 4096

        # The UnixFilesystem path - whose lstat is stat - is on, or nil. Raises IOError when it can't be read.
        def filesystem_of(path, stat)
          buffer = statfs(path)
          if Native::Interop::Platform.current == :mac_os
            # f_owner u32 @56, f_type u32 @60, f_flags u32 @64, f_fssubtype u32 @68, f_fstypename char[16] @72.
            owner, _, flags = buffer[56, 12].unpack("L3")
            return UnixFilesystem.from_mac_os(flags, buffer[72, 16].unpack1("Z*"), owner)
          end

          # f_type is 32 bits wide in the kernel, whatever width and sign this architecture gives it.
          UnixFilesystem.from_linux(buffer[0, Fiddle::SIZEOF_LONG].unpack1("l!") & 0xFFFF_FFFF) do
            UnixFilesystem.fuse_mount_user(File.binread("/proc/self/mountinfo"), stat.dev_major, stat.dev_minor)
          rescue SystemCallError
            nil
          end
        end

        private

        def statfs(path)
          buffer = Fiddle::Pointer.malloc(BUFFER_SIZE, Fiddle::RUBY_FREE)
          until function.call(path, buffer).zero?
            errno = Fiddle.last_error
            next if errno == Errno::EINTR::Errno

            raise IOError, "Could not examine the filesystem '#{path}' is on (errno #{errno})."
          end
          buffer
        end

        # On an Intel Mac the plain name fills an older, different struct.
        def function
          name = RUBY_PLATFORM.match?(/x86_64-darwin/) ? "statfs$INODE64" : "statfs"
          @function ||= Fiddle::Function.new(Fiddle::Handle::DEFAULT[name], [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP],
                                             Fiddle::TYPE_INT)
        end
      end
    end
    # :nocov:
  end
end
