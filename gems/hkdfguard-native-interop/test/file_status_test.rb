# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"

class FileStatusTest < Minitest::Test
  include InteropTest

  FakeStat = Struct.new(:uid, :gid, :mode, :ftype)

  def test_from_stat_reads_owner_group_bits_and_type
    Dir.mktmpdir do |dir|
      file = File.join(dir, "f")
      File.write(file, "x")
      File.chmod(0o640, file)
      status = I::FileStatus.from_stat(File.lstat(file))

      assert_equal [Process.euid, :regular_file], [status.owner_id, status.type] unless Gem.win_platform?

      assert_equal :directory, I::FileStatus.from_stat(File.lstat(dir)).type
      assert_nil status.acl_write_grants
    end
  end

  def test_type_of_every_kind
    {
      "file" => :regular_file, "directory" => :directory, "link" => :symbolic_link, "fifo" => :other
    }.each do |ftype, type|
      assert_equal type, I::FileStatus.from_stat(FakeStat.new(0, 0, 0o100644, ftype), []).type
    end
  end

  def test_write_bits_and_permissions
    status = I::FileStatus.from_stat(FakeStat.new(5, 6, 0o040777, "directory"), [])

    assert_equal [5, 6, 0o777, []], [status.owner_id, status.group_id, status.permissions, status.acl_write_grants]
    assert_predicate status, :other_write?
    assert_predicate status, :group_write?
    plain = I::FileStatus.new(owner_id: 0, group_id: 0, permissions: 0o755, type: :directory)

    refute_predicate plain, :other_write?
    refute_predicate plain, :group_write?
  end

  def test_describe
    assert_equal(["symbolic link", "directory", "regular file", "special file"],
                 %i[symbolic_link directory regular_file other].map { I::FileStatus.describe(_1) })
  end

  def test_acl_write_grant_names_its_principal
    assert_equal "group 80", I::AclWriteGrant.new(group: true, id: 80).to_s
    assert_equal "uid 501", I::AclWriteGrant.new(group: false, id: 501).to_s
    assert_equal "an unresolvable principal", I::AclWriteGrant::UNKNOWN.to_s
  end

  def test_file_identity_changes_with_the_content
    Dir.mktmpdir do |dir|
      file = File.join(dir, "f")
      File.write(file, "x")
      before = I::FileIdentity.from_stat(File.stat(file))

      assert_equal before, I::FileIdentity.from_stat(File.stat(file))
      File.write(file, "xy")

      refute_equal before, I::FileIdentity.from_stat(File.stat(file))
    end
  end

  def test_not_found_is_a_hkdfguard_error
    assert_kind_of HkdfGuard::Error, I::NativeLibraryNotFoundError.new("missing")
  end
end
