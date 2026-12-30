# frozen_string_literal: true

require_relative "test_helper"

class UnixChecksTest < Minitest::Test
  include SecureFileTest

  ROOT = 0
  APP = 1000
  DEPLOYER = 1001
  DEPLOYERS = 2001
  PATH = "/etc/hkdfguard/secrets.json"

  def setup
    @fs = FakeFs.new(
      "/" => SecureFileTest.status(ROOT, ROOT, 0o755),
      "/etc" => SecureFileTest.status(ROOT, ROOT, 0o755),
      "/etc/hkdfguard" => SecureFileTest.status(ROOT, ROOT, 0o755),
      PATH => SecureFileTest.status(ROOT, ROOT, 0o644, :regular_file)
    )
  end

  def resolve(path = PATH, trust = SF::KeyFileTrust::ADMINISTRATORS_ONLY)
    SF::UnixChecks.resolve_trusted(path, trust, @fs.method(:status), @fs.method(:read_link))
  end

  def untrusted(why, path = PATH, trust = SF::KeyFileTrust::ADMINISTRATORS_ONLY)
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { resolve(path, trust) }
    assert_equal "'#{path}' is not trusted: #{why}. Keep it where only root (or a trusted deployer, see " \
                 "KeyFileTrust) can write, all the way up from /.", error.message
  end

  def set(path, *)
    @fs.statuses[path] = SecureFileTest.status(*)
  end

  def deployer = SF::KeyFileTrust.new(unix_user_ids: [DEPLOYER])
  def grant(group, id) = I::AclWriteGrant.new(group: group, id: id)

  def test_root_owned_throughout_resolves
    assert_equal PATH, resolve
  end

  def test_readable_by_others_is_never_refused
    set(PATH, ROOT, ROOT, 0o444, :regular_file)

    assert_equal PATH, resolve
  end

  def test_owners
    set(PATH, APP, APP, 0o600, :regular_file)
    untrusted("'#{PATH}' is owned by uid 1000, not root or a trusted user")
    set(PATH, DEPLOYER, DEPLOYER, 0o600, :regular_file)

    assert_equal PATH, resolve(PATH, deployer)
    set("/etc/hkdfguard", APP, APP, 0o755)
    untrusted("'/etc/hkdfguard' is owned by uid 1000, not root or a trusted user", PATH, deployer)
    set("/", APP, APP, 0o755)
    untrusted("'/' is owned by uid 1000, not root or a trusted user")
  end

  def test_root_that_cannot_be_examined
    @fs.statuses.delete("/")
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { resolve }

    assert_equal "'/' could not be examined.", error.message
  end

  def test_writable_by_others_or_an_untrusted_group
    set("/etc/hkdfguard", ROOT, ROOT, 0o1777)
    untrusted("'/etc/hkdfguard' is writable by every user")
    set("/etc/hkdfguard", ROOT, ROOT, 0o755)
    set(PATH, ROOT, ROOT, 0o666, :regular_file)
    untrusted("'#{PATH}' is writable by every user", PATH, SF::KeyFileTrust.new(unix_group_ids: [ROOT]))
    set(PATH, ROOT, DEPLOYERS, 0o664, :regular_file)
    untrusted("'#{PATH}' is writable by group 2001, which is not a trusted group")

    assert_equal PATH, resolve(PATH, SF::KeyFileTrust.new(unix_group_ids: [DEPLOYERS]))
    set(PATH, ROOT, APP, 0o664, :regular_file)
    untrusted("'#{PATH}' is writable by group 1000, which is not a trusted group", PATH,
              SF::KeyFileTrust.new(unix_group_ids: [DEPLOYERS]))
  end

  def test_acl_grants
    set("/etc/hkdfguard", ROOT, ROOT, 0o755, :directory, [grant(false, APP)])
    untrusted("'/etc/hkdfguard' has an access control list entry that lets uid 1000 change it (remove it with " \
              "chmod -a on macOS, setfacl -x on Linux)")
    set("/etc/hkdfguard", ROOT, ROOT, 0o755)
    set(PATH, ROOT, ROOT, 0o644, :regular_file, [grant(true, APP)])
    untrusted("'#{PATH}' has an access control list entry that lets group 1000 change it (remove it with chmod -a " \
              "on macOS, setfacl -x on Linux)")
    set(PATH, ROOT, ROOT, 0o644, :regular_file, [I::AclWriteGrant::UNKNOWN])
    untrusted("'#{PATH}' has an access control list entry that lets an unresolvable principal change it (remove " \
              "it with chmod -a on macOS, setfacl -x on Linux)", PATH,
              SF::KeyFileTrust.new(unix_user_ids: [0xFFFF_FFFF]))
    trust = SF::KeyFileTrust.new(unix_user_ids: [DEPLOYER], unix_group_ids: [DEPLOYERS])
    set(PATH, ROOT, ROOT, 0o644, :regular_file, [grant(false, ROOT), grant(false, DEPLOYER), grant(true, DEPLOYERS)])

    assert_equal PATH, resolve(PATH, trust)
  end

  def test_symbolic_links
    @fs.statuses["/etc/link"] = SecureFileTest.status(ROOT, ROOT, 0o777, :symbolic_link)
    @fs.links["/etc/link"] = "hkdfguard"

    assert_equal PATH, resolve("/etc/link/secrets.json")
    @fs.links["/etc/link"] = "/etc/hkdfguard"

    assert_equal PATH, resolve("/etc/link/secrets.json")
    @fs.statuses["/etc/link"] = SecureFileTest.status(DEPLOYER, DEPLOYER, 0o777, :symbolic_link)

    assert_equal PATH, resolve("/etc/link/secrets.json", deployer)
    untrusted("'/etc/link' is a symbolic link owned by uid 1001, and only links owned by root or a trusted user " \
              "are followed", "/etc/link/secrets.json")
  end

  def test_symbolic_link_into_an_untrusted_directory
    @fs.statuses["/tmp"] = SecureFileTest.status(ROOT, ROOT, 0o1777)
    @fs.statuses["/etc/link"] = SecureFileTest.status(ROOT, ROOT, 0o777, :symbolic_link)
    @fs.links["/etc/link"] = "/tmp"
    untrusted("'/tmp' is writable by every user", "/etc/link/secrets.json")
  end

  def test_symbolic_link_loop_and_unreadable_link
    @fs.statuses["/etc/loop"] = SecureFileTest.status(ROOT, ROOT, 0o777, :symbolic_link)
    @fs.links["/etc/loop"] = "/etc/loop"
    untrusted("it follows more than 40 symbolic links", "/etc/loop")
    @fs.links.delete("/etc/loop")
    untrusted("'/etc/loop' could not be read as a symbolic link", "/etc/loop")
  end

  def test_dot_and_dot_dot_resolve_after_links
    @fs.statuses["/etc/link"] = SecureFileTest.status(ROOT, ROOT, 0o777, :symbolic_link)
    @fs.links["/etc/link"] = "hkdfguard/."

    assert_equal PATH, resolve("/etc/./link/../hkdfguard//secrets.json")
    assert_equal PATH, resolve("/../etc/hkdfguard/secrets.json")
  end

  def test_not_found
    error = assert_raises(HkdfGuard::FileNotFoundError) { resolve("/etc/hkdfguard/missing.json") }

    assert_equal "'/etc/hkdfguard/missing.json' was not found ('/etc/hkdfguard/missing.json' does not exist).",
                 error.message
    assert_equal "/etc/hkdfguard/missing.json", error.path
    error = assert_raises(HkdfGuard::FileNotFoundError) { resolve("#{PATH}/x") }

    assert_equal "'#{PATH}/x' runs through '#{PATH}', which is not a directory.", error.message
  end

  def test_not_a_regular_file
    untrusted("it resolves to '/etc/hkdfguard', which is not a regular file", "/etc/hkdfguard")
    set(PATH, ROOT, ROOT, 0o644, :other)
    untrusted("it resolves to '#{PATH}', which is not a regular file")
  end

  # P-9 (27 December 2026 review): a filesystem whose owners and modes someone else chooses.
  def test_an_unreliable_filesystem_is_refused_for_the_file_and_every_folder
    fs = SF::UnixFilesystem
    {
      fs.new(kind: :network, name: "nfs") =>
        "a network or host-shared filesystem (nfs), where another machine decides who may write a file, whatever " \
        "owner and mode it shows here",
      fs.new(kind: :owners_ignored, name: "exfat") =>
        "a volume (exfat) mounted with ownership ignored, where whoever asks is treated as each file's owner",
      fs.new(kind: :user_mounted, name: "fuse", mounted_by: APP) =>
        "a filesystem (fuse) mounted by uid 1000, not root or a trusted user, and whoever mounts one decides the " \
        "owners and modes it shows",
      fs.new(kind: :user_mounted, name: "fuse") =>
        "a filesystem (fuse) mounted by an unknown account, not root or a trusted user, and whoever mounts one " \
        "decides the owners and modes it shows"
    }.each do |filesystem, why|
      ["/", "/etc/hkdfguard", PATH].each do |path|
        setup
        @fs.statuses[path] = @fs.statuses[path].with(filesystem: filesystem)
        untrusted("'#{path}' is on #{why}", PATH, deployer)
      end
    end
  end

  def test_a_filesystem_root_or_a_trusted_user_mounted_is_accepted
    [ROOT, DEPLOYER].each do |user|
      mounted = SF::UnixFilesystem.new(kind: :user_mounted, name: "fuse", mounted_by: user)
      @fs.statuses[PATH] = @fs.statuses[PATH].with(filesystem: mounted)

      assert_equal PATH, resolve(PATH, deployer)
    end
  end

  def test_relative_path
    error = assert_raises(ArgumentError) { resolve("etc/hkdfguard/secrets.json") }

    assert_equal "'etc/hkdfguard/secrets.json' is not an absolute path.", error.message
  end

  def test_parent_of
    assert_equal "/etc", SF::UnixChecks.parent_of("/etc/hkdfguard")
    assert_equal "/", SF::UnixChecks.parent_of("/etc")
    assert_equal "/", SF::UnixChecks.parent_of("/")
    assert_equal "/", SF::UnixChecks.parent_of("relative")
  end

  def test_key_file_trust
    trust = SF::KeyFileTrust.new(windows_principals: ["S-1-5-21-1-2-3-1005"], unix_user_ids: 7, unix_group_ids: [8])

    assert_equal [["S-1-5-21-1-2-3-1005"], [7], [8]],
                 [trust.windows_principals, trust.unix_user_ids, trust.unix_group_ids]
    assert_predicate trust.windows_principals.first, :frozen?
    assert_empty SF::KeyFileTrust::ADMINISTRATORS_ONLY.unix_user_ids
    assert_raises(ArgumentError) { SF::KeyFileTrust.new(windows_principals: [1]) }
    assert_raises(ArgumentError) { SF::KeyFileTrust.new(unix_user_ids: [-1]) }
    assert_raises(ArgumentError) { SF::KeyFileTrust.new(unix_group_ids: ["0"]) }
  end
end
