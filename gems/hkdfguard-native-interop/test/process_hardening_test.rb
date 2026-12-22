# frozen_string_literal: true

require_relative "test_helper"

class ProcessHardeningTest < Minitest::Test
  include InteropTest

  H = I::ProcessHardening

  def library(status)
    flags = []
    [FakeLibrary.new(harden_process: ->(f) { (flags << f) && status }), flags]
  end

  def test_options_become_the_native_flags
    fake, flags = library(S::OK)

    assert_nil H.apply(binding: fake.native_binding)
    assert_nil H.apply(H::REQUIRE_PROTECTED_SIGNATURE, binding: fake.native_binding)
    assert_equal [0, 1], flags
  end

  def test_an_unknown_option_never_reaches_native_code
    fake, flags = library(S::OK)
    [2, 3, -1, :none, nil].each do |bad|
      error = assert_raises(ArgumentError) { H.apply(bad, binding: fake.native_binding) }
      assert_equal "Unknown process hardening option: #{bad.inspect}.", error.message
    end
    assert_empty flags
  end

  def test_a_failure_raises_with_the_status_and_its_meaning
    fake, = library(S::PROCESS_HARDENING_FAILED)
    error = assert_raises(HkdfGuard::InvalidOperationError) { H.apply(binding: fake.native_binding) }
    meaning = I::StatusDescriptions.describe(S::PROCESS_HARDENING_FAILED)

    assert_equal "Native process hardening failed with status -20 (#{meaning}).", error.message
  end

  def test_an_unknown_failure_raises_with_the_status_alone
    fake, = library(-7)
    error = assert_raises(HkdfGuard::InvalidOperationError) { H.apply(binding: fake.native_binding) }
    assert_equal "Native process hardening failed with status -7.", error.message
  end

  def test_a_library_without_hardening_fails
    fake = FakeLibrary.new(exported: I::FiddleApi::EXPORTS.keys - ["hkdfguard_harden_process_with_flags"])
    error = assert_raises(HkdfGuard::InvalidOperationError) { H.apply(binding: fake.native_binding) }
    assert_match(/\ANative process hardening failed with status -2147483648 \(the installed native library lacks /,
                 error.message)
  end
end
