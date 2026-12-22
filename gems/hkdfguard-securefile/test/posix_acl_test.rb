# frozen_string_literal: true

require_relative "test_helper"

class PosixAclTest < Minitest::Test
  include SecureFileTest

  A = SF::PosixAcl
  USER_OBJ = 0x01
  GROUP_OBJ = 0x04
  OTHER = 0x20

  def acl(*entries, version: 2) = [version].pack("V") + entries.map { _1.pack("vvV") }.join
  def grants(bytes) = A.write_grants(bytes, "/etc/x")
  def grant(group, id) = I::AclWriteGrant.new(group: group, id: id)

  def test_no_attribute_grants_nothing_beyond_the_mode_bits
    assert_equal [], grants(nil)
  end

  def test_named_entries_that_may_write_are_grants
    bytes = acl([USER_OBJ, 7, 0xFFFF_FFFF], [A::USER, 7, 65_534], [A::USER, 5, 1000], [GROUP_OBJ, 7, 0xFFFF_FFFF],
                [A::GROUP, 2, 2001], [A::MASK, 7, 0xFFFF_FFFF], [OTHER, 5, 0xFFFF_FFFF])

    assert_equal [grant(false, 65_534), grant(true, 2001)], grants(bytes)
  end

  def test_a_mask_without_write_leaves_no_named_entry_able_to_write
    assert_equal [], grants(acl([A::USER, 7, 65_534], [A::MASK, 5, 0xFFFF_FFFF]))
  end

  def test_an_acl_it_cant_read_is_refused
    ["", "\x02\x00\x00", acl([A::USER, 7, 1], version: 1), "#{acl([A::USER, 7, 1])}\x00"].each do |bytes|
      error = assert_raises(IOError) { grants(bytes.b) }

      assert_equal "Could not read the access control list of '/etc/x': it isn't a version 2 POSIX ACL.", error.message
    end
  end
end
