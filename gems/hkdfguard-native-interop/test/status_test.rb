# frozen_string_literal: true

require_relative "test_helper"

class StatusTest < Minitest::Test
  include InteropTest

  def test_every_code_is_a_constant_by_the_header_numbers
    assert_equal 0, S::OK
    assert_equal(-17, S::KEK_NOT_FOUND)
    assert_equal(-100, S::MAC_KEYCHAIN_READ_FAILED)
    assert_equal(-117, S::CIPHERTEXT_AUTH_FAILED)
    assert_equal(-2**31, S::NOT_SUPPORTED)
    assert_equal S::CODES.size, S::CODES.values.uniq.size
  end

  def test_name_is_the_dotnet_name_or_the_number
    assert_equal "FileOutsideRoots", S.name(-40)
    assert_equal "-7", S.name(-7)
  end

  def test_capabilities_are_flags
    assert C.has?(C::AEAD | C::WRAPPED, C::WRAPPED)
    refute C.has?(C::AEAD, C::SECRETS)
    assert C.has?(C::NONE, C::NONE)
  end

  def test_describe_prefers_the_platform_text_then_the_common_one
    d = I::StatusDescriptions

    assert_match(/keychain/, d.describe(S::MAC_KEYCHAIN_READ_FAILED, :mac_os))
    assert_match(/KeyFileRoots/, d.describe(S::FILE_OUTSIDE_ROOTS, :mac_os))
    refute_equal d.describe(S::FILE_OUTSIDE_ROOTS, :mac_os), d.describe(S::FILE_OUTSIDE_ROOTS, :windows)
    assert_equal d.describe(S::CIPHERTEXT_AUTH_FAILED, :linux), d.describe(S::CIPHERTEXT_AUTH_FAILED, :other)
    assert_nil d.describe(-7, :linux)
    assert_match(/lacks the functions this call needs/, d.describe(S::NOT_SUPPORTED, :other))
    assert_equal d.describe(S::FILE_OUTSIDE_ROOTS, I::Platform.current), d.describe(S::FILE_OUTSIDE_ROOTS)
  end

  def test_every_platform_text_is_for_a_known_code
    [I::StatusDescriptions::COMMON, *I::StatusDescriptions::BY_PLATFORM.values].each do |texts|
      assert_empty texts.keys - S::CODES.values
    end
  end

  def test_platform_from_host_os
    assert_equal :windows, I::Platform.current("mingw32")
    assert_equal :windows, I::Platform.current("mswin64_140")
    assert_equal :mac_os, I::Platform.current("darwin27")
    assert_equal :linux, I::Platform.current("linux-gnu")
    assert_equal :other, I::Platform.current("freebsd14")
  end

  def test_revocation_policy_refuses_only_a_definite_revocation
    policy = I::MacOs::RevocationPolicy
    [-67_820, -66_992, -2_147_409_652].each do |status|
      assert policy.refuses?(status)
      error = assert_raises(HkdfGuard::SecurityCheckError) { policy.verify("/lib", status) }
      assert_equal "'/lib' is signed with a certificate, or notarized under a ticket, that has been revoked " \
                   "(OSStatus #{status}); refusing to load it. Install a current release.", error.message
    end
    [0, -67_050, -2_147_409_654].each do |status|
      refute policy.refuses?(status)
      assert_nil policy.verify("/lib", status)
    end
  end
end
