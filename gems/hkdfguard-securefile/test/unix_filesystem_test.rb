# frozen_string_literal: true

require_relative "test_helper"

# P-9 (27 December 2026 review): which filesystems' owners and modes can be relied on.
class UnixFilesystemTest < Minitest::Test
  include SecureFileTest

  U = SF::UnixFilesystem

  MOUNTINFO = <<~TEXT
    22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
    36 22 0:42 / /mnt/a rw,nosuid shared:9 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000
    37 22 0:43 / /mnt/b rw - fuse.csi driver rw,user_id=0,group_id=0,allow_other
    38 22 0:44 / /mnt/c rw - virtiofs share rw
    39 22 0:45 / /mnt/d rw - fuse.odd x rw,group_id=0
    40 22 0:46 / /mnt/e rw - fuse.odd x rw,user_id=many
    not a mount
  TEXT

  def linux(magic) = U.from_linux(magic) { flunk "asked who mounted it" }

  # ext4, overlayfs (a container's own), tmpfs, and Docker Desktop's bind mounts, accepted on purpose.
  def test_a_local_linux_filesystem_is_relied_on
    [0xef53, 0x794c7630, 0x01021994, 0x6a656a63].each { |magic| assert_nil linux(magic) }
  end

  def test_linux_network_filesystems_are_recognised
    { 0x6969 => "nfs", 0x517b => "smb", 0xff534d42 => "cifs", 0xfe534d42 => "smb2", 0x01021997 => "9p",
      0x00c36400 => "ceph", 0x5346414f => "afs", 0x6b414653 => "afs", 0x73757245 => "coda", 0x564c => "ncp",
      0x0bd00bd0 => "lustre", 0x47504653 => "gpfs", 0x786f4256 => "vboxsf", 0xbacbacbc => "vmhgfs",
      0x19830326 => "beegfs", 0x7461636f => "ocfs2", 0x01161970 => "gfs2", 0x20030528 => "orangefs",
      0xaad7aaea => "panfs", 0xbeefdead => "snfs", 0x61636673 => "acfs", 0x013111a8 => "ibrix",
      0x7c7c6673 => "prl_fs" }.each do |magic, fs|
      assert_equal U.new(kind: :network, name: fs), linux(magic)
    end
  end

  def test_fuse_carries_who_mounted_it
    assert_equal U.new(kind: :user_mounted, name: "fuse", mounted_by: 1000), U.from_linux(U::FUSE_MAGIC) { 1000 }
  end

  # Then: no such device; virtiofs, which the host serves; no user; something that isn't one.
  def test_the_fuse_mounts_user_is_found_by_device
    found = [42, 43, 1, 44, 45, 46].map { |minor| U.fuse_mount_user(MOUNTINFO, 0, minor) }

    assert_equal [1000, 0, nil, nil, nil, nil], found
  end

  def test_a_mac_os_filesystem_is_relied_on_only_when_local_keeping_owners_and_mounted_by_root
    local = U::MNT_LOCAL

    assert_nil U.from_mac_os(local, "apfs", 0)
    assert_equal U.new(kind: :network, name: "smbfs"), U.from_mac_os(0, "smbfs", 0)
    assert_equal U.new(kind: :owners_ignored, name: "exfat"), U.from_mac_os(local | U::MNT_IGNORE_OWNERSHIP, "exfat", 0)
    assert_equal U.new(kind: :user_mounted, name: "apfs", mounted_by: 501), U.from_mac_os(local, "apfs", 501)
  end

  def test_the_real_reader
    skip "statfs is Linux's and macOS's" if I::Platform.current == :windows
    reader = U::Reader.new

    assert_nil reader.filesystem_of("/", File.lstat("/"))
    error = assert_raises(IOError) { reader.filesystem_of("/hkdfguard-never-there", nil) }
    assert_match(%r{\ACould not examine the filesystem '/hkdfguard-never-there' is on}, error.message)
  end
end
