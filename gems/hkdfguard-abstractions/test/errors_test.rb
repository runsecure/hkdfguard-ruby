# frozen_string_literal: true

require_relative "test_helper"

class ErrorsTest < Minitest::Test
  def test_every_error_is_a_hkdfguard_error_and_its_ruby_counterpart
    {
      HkdfGuard::CryptographicError => StandardError,
      HkdfGuard::AuthenticationTagMismatchError => HkdfGuard::CryptographicError,
      HkdfGuard::EncryptionLimitReachedError => HkdfGuard::CryptographicError,
      HkdfGuard::KeyNotFoundError => KeyError,
      HkdfGuard::FormatError => StandardError,
      HkdfGuard::InvalidDataError => StandardError,
      HkdfGuard::InvalidOperationError => StandardError,
      HkdfGuard::ObjectDisposedError => HkdfGuard::InvalidOperationError,
      HkdfGuard::UnauthorizedAccessError => StandardError,
      HkdfGuard::FileNotFoundError => IOError,
      HkdfGuard::PlatformNotSupportedError => StandardError,
      HkdfGuard::SecurityCheckError => StandardError,
      HkdfGuard::AggregateError => StandardError
    }.each do |error, parent|
      assert_operator error, :<, parent
      assert_operator error, :<, HkdfGuard::Error
    end
  end

  def test_file_not_found_carries_its_path
    error = HkdfGuard::FileNotFoundError.new("missing", path: "/a/b")

    assert_equal "/a/b", error.path
    assert_equal "missing", error.message
    assert_nil HkdfGuard::FileNotFoundError.new.path
  end

  def test_aggregate_keeps_a_frozen_copy_of_its_errors
    inner = [ArgumentError.new("a")]
    error = HkdfGuard::AggregateError.new("several", inner)
    inner << ArgumentError.new("b")

    assert_equal 1, error.errors.size
    assert_predicate error.errors, :frozen?
  end
end
