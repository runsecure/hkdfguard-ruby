# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class TrustedFileTest < Minitest::Test
  include SecureFileTest
  include SecureFileTest::RealFiles

  TF = SF::TrustedFile

  def contents(text, max, &) = TF.read_contents(StringIO.new(text.b), "/s", max, &)

  def test_read_contents
    assert_equal "secret".b, contents("secret", 100)
    assert_equal "12345".b, contents("12345", 5)
    assert_equal "".b, contents("", 5)
    assert_equal Encoding::BINARY, contents("x", 5).encoding
  end

  def test_over_the_limit_is_refused_reading_only_one_byte_past
    io = StringIO.new("x" * 100)
    error = assert_raises(HkdfGuard::InvalidDataError) { TF.read_contents(io, "/s", 10) }

    assert_equal "'/s' is larger than 10 bytes, the most it may be.", error.message
    assert_equal 11, io.pos
  end

  def test_the_parser_sees_the_contents_in_a_buffer_closed_afterwards
    seen = nil
    result = contents("secret", 10) do |buffer|
      seen = buffer
      buffer.read
    end

    assert_equal "secret".b, result
    assert_predicate seen, :closed?
    error = assert_raises(RuntimeError) { contents("secret", 10) { |buffer| (seen = buffer) && raise("parse failed") } }

    assert_equal "parse failed", error.message
    assert_predicate seen, :closed?
  end

  def test_invalid_arguments_are_refused_before_anything_is_opened
    trust = SF::KeyFileTrust::ADMINISTRATORS_ONLY

    [[nil, trust, 1], ["", trust, 1], ["/x", nil, 1], ["/x", trust, 0], ["/x", trust, -1], ["/x", trust, 1.5],
     ["/x", trust, TF::MAX_LENGTH]].each do |path, t, max|
      assert_raises(ArgumentError) { TF.read(path, t, max) }
    end
  end

  # Real files

  def windows? = I::Platform.current == :windows

  # path as an error names it: on Windows the full path, with backslashes.
  def as_reported(path) = windows? ? path.tr("/", "\\") : path

  def unix_system_only = (skip "UnixSystem is Linux's and macOS's" if windows?)

  def test_reads_a_file_with_its_owner_trusted
    path = write("secret.txt", "s3cret")

    assert_equal "s3cret".b, TF.read(path, me, 100)
    assert_equal "s3cret".b, TF.read(path, me, 100, &:read)
  end

  def test_a_file_the_user_owns_is_refused_by_default
    skip "root owns, and so trusts, the test folder" if root?
    path = write("secret.txt", "s3cret")
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { TF.read(path, SF::KeyFileTrust::ADMINISTRATORS_ONLY, 100) }

    if windows?
      # This account owns the file, or holds write rights on it through the home folder's entries.
      assert_match(/is not trusted: .*(is owned by|grants .* to)/, error.message)
    else
      assert_match(/is owned by uid #{Process.euid}, not root or a trusted user/, error.message)
    end
  end

  def test_over_the_limit_is_refused_without_parsing
    path = write("big.txt", "x" * 20)
    parsed = false
    assert_raises(HkdfGuard::InvalidDataError) { TF.read(path, me, 10) { parsed = true } }
    refute parsed
  end

  def test_a_relative_path_is_read_from_the_working_directory
    write("relative.txt", "r")

    Dir.chdir(@dir) { assert_equal "r".b, TF.read("relative.txt", me, 10) }
  end

  def test_a_root_owned_system_file_is_read
    hosts = windows? ? File.join(ENV.fetch("SystemRoot"), "System32", "drivers", "etc", "hosts") : "/etc/hosts"

    assert_operator TF.read(hosts, SF::KeyFileTrust::ADMINISTRATORS_ONLY, 1 << 20).bytesize, :positive?
  end

  def test_a_file_under_the_shared_temp_directory_is_refused
    if windows?
      # Windows has no one shared temporary folder; a folder Everyone may write in stands for one.
      path = write("shared/secret.txt", "x")
      allow_others_to_write(File.dirname(path))
      error = assert_raises(HkdfGuard::UnauthorizedAccessError) { TF.read(path, me, 10) }

      assert_match(/grants .* to Everyone|S-1-1-0/, error.message)
    else
      error = assert_raises(HkdfGuard::UnauthorizedAccessError) do
        TF.read("/tmp/hkdfguard-never-there", SF::KeyFileTrust.new(unix_user_ids: [Process.euid]), 10)
      end
      assert_match(/is writable by every user|is a symbolic link owned by|is owned by uid/, error.message)
    end
  end

  def test_a_missing_file_is_not_found
    error = assert_raises(HkdfGuard::FileNotFoundError) { TF.read(File.join(@dir, "missing"), me, 10) }

    assert_equal as_reported(File.join(@dir, "missing")), error.path
  end

  def test_a_group_or_world_writable_file_is_refused
    path = write("open.txt", "x")
    allow_others_to_write(path)
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { TF.read(path, me, 10) }

    assert_match(windows? ? /grants .* to Everyone|S-1-1-0/ : /is writable by every user/, error.message)
  end

  def test_a_file_locked_for_writing_is_refused
    path = write("locked.txt", "x")
    # An exclusive lock on Linux and macOS; on Windows, a handle open for writing.
    File.open(path, windows? ? "r+" : "r") do |writer|
      writer.flock(File::LOCK_EX) unless windows?
      error = assert_raises(IOError) { TF.read(path, me, 10) }

      assert_equal "The process cannot access the file '#{as_reported(path)}' because it is being used by another " \
                   "process.", error.message
    end
  end

  def test_open_maps_errors
    unix_system_only
    system = SF::UnixSystem.new
    assert_raises(HkdfGuard::FileNotFoundError) { system.open(File.join(@dir, "missing"), "missing") }
    path = write("unreadable.txt", "x", mode: 0o000)
    skip "root reads any file" if root?

    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { system.open(path, "unreadable.txt") }
    assert_equal "Access to the path 'unreadable.txt' is denied.", error.message
  end

  def test_status_maps_errors
    unix_system_only
    system = SF::UnixSystem.new(macos: false)

    assert_nil system.status(File.join(@dir, "missing"))
    assert_nil system.status(File.join(write("f", "x"), "below"))
    assert_nil system.status(File.join(@dir, "f")).acl_write_grants
    assert_raises(IOError) { system.status(File.join(@dir, "x" * 300)) }
    assert_nil system.read_link(File.join(@dir, "f"))
    locked = File.join(@dir, "locked")
    Dir.mkdir(locked, 0o000)
    skip "root looks anywhere" if root?

    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { system.status(File.join(locked, "x")) }
    assert_equal "This account may not look up '#{locked}/x' (EACCES).", error.message
  end

  def test_status_reads_acl_grants_on_macos_but_not_for_links
    unix_system_only
    reader = Object.new
    def reader.acl_write_grants(_path) = [HkdfGuard::Native::Interop::AclWriteGrant.new(group: true, id: 12)]
    system = SF::UnixSystem.new(macos: true, acl_reader: reader)
    file = write("f", "x")
    File.symlink(file, File.join(@dir, "link"))

    assert_equal [12], system.status(file).acl_write_grants.map(&:id)
    assert_nil system.status(File.join(@dir, "link")).acl_write_grants
    assert_equal file, system.read_link(File.join(@dir, "link"))
  end

  def test_the_real_acl_reader_on_macos
    skip "macOS only" unless I::Platform.current == :mac_os

    file = write("f", "x")

    assert_equal [], SF::UnixSystem.new.status(file).acl_write_grants
    system("chmod", "+a", "everyone allow write", file, exception: true)
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { TF.read(file, me, 10) }
    assert_match(/has an access control list entry that lets group 12 change it/, error.message)
  end
end
