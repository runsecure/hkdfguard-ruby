# frozen_string_literal: true

require_relative "test_helper"

class NativeCryptoProviderTest < Minitest::Test
  include NativeTest

  P = N::NativeCryptoProvider

  def setup
    @native = FakeNative.new
    @logger = HkdfGuardTest::RecordingLogger.new
  end

  def key_file(algorithm = AES, logger: @logger) = P.for_key_file(@native, SERVICE, KEY_FILE, algorithm, logger)

  def wrapped(algorithm = CHACHA, logger: @logger)
    P.for_wrapped_key(@native, SERVICE, HkdfGuard::SecretBuffer.from(+"payload-1"), algorithm, logger)
  end

  def test_a_key_file_round_trips_and_names_itself
    provider = key_file
    plaintext = HkdfGuardTest.bytes("hello")

    value = provider.encrypt(plaintext, "aad")
    opened = provider.decrypt(value, "aad")

    assert_equal "hello", opened.read
    assert_equal "\0" * 5, plaintext
    assert_equal 44, value.bytesize
    assert_equal [SERVICE, KEY_FILE, AES], [provider.service_name, provider.key_file_path, provider.algorithm]
    refute_predicate provider, :wrapped?
    refute_predicate provider, :payload_released?
    assert_equal "#<HkdfGuard::Native::NativeCryptoProvider Key file '#{KEY_FILE}' of service '#{SERVICE}'>",
                 provider.inspect
    assert_equal [:encrypt, SERVICE, KEY_FILE, AES], @native.calls.first
  ensure
    opened&.close
  end

  def test_a_wrapped_key_round_trips_and_is_released_on_close
    provider = wrapped
    value = provider.encrypt(+"hello")

    assert_equal "hello", provider.decrypt(value).read
    assert_predicate provider, :wrapped?
    assert_equal [:encrypt_wrapped, SERVICE, "payload-1", CHACHA], @native.calls.first
    provider.close
    provider.close

    assert_predicate provider, :closed?
    assert_predicate provider, :payload_released?
    assert_equal ["payload-1"], @native.released
    assert_match(/ closed>\z/, provider.inspect)
  end

  def test_a_closed_provider_refuses_and_still_wipes_the_plaintext
    provider = key_file
    provider.close
    plaintext = HkdfGuardTest.bytes("secret")

    assert_raises(HkdfGuard::ObjectDisposedError) { provider.encrypt(plaintext) }
    assert_equal "\0" * 6, plaintext
    assert_raises(HkdfGuard::ObjectDisposedError) { provider.decrypt("A" * 40) }
    assert_empty @native.calls
  end

  def test_close_during_a_call_releases_when_the_call_ends
    provider = wrapped
    @native.answer(:encrypt_wrapped, lambda do
      provider.close

      assert_empty @native.released, "not released under a call still using the payload"
      I::Result.new(status: S::OK, output: "A" * 44)
    end)

    assert_equal "A" * 44, provider.encrypt(+"hello")
    assert_equal ["payload-1"], @native.released
  end

  # L28 (second review): a call that starts after close is refused even while another is in flight.
  def test_a_call_after_close_is_refused_while_another_is_in_flight
    provider = wrapped
    calls = 0
    @native.answer(:encrypt_wrapped, lambda do
      calls += 1
      provider.close
      plaintext = HkdfGuardTest.bytes("later") if calls == 1

      assert_raises(HkdfGuard::ObjectDisposedError) { provider.decrypt("A" * 44) }
      assert_raises(HkdfGuard::ObjectDisposedError) { provider.encrypt(plaintext) } if calls == 1
      assert_equal "\0" * 5, plaintext if calls == 1
      I::Result.new(status: S::OK, output: "A" * 44)
    end)

    assert_equal "A" * 44, provider.encrypt(+"hello")
    assert_equal 1, calls
    assert_equal ["payload-1"], @native.released
  end

  def test_plaintext_past_the_native_maximum_is_refused
    plaintext = HkdfGuardTest.bytes("x")
    HkdfGuard::Plaintext.stub(:bytesize, I::HkdfGuardNative::AEAD_MAX_PLAINTEXT_LENGTH + 1) do
      error = assert_raises(ArgumentError) { key_file.encrypt(plaintext) }
      assert_equal "The plaintext is over the native maximum of 1610612705 bytes.", error.message
    end
    assert_equal "\0", plaintext
    assert_empty @native.calls
  end

  def test_a_value_of_the_wrong_length_is_discarded
    value = +"A" * 48
    @native.answer(:encrypt, I::Result.new(status: S::OK, output: value))

    error = assert_raises(HkdfGuard::CryptographicError) { key_file.encrypt(+"hello") }
    assert_equal "Key file '#{KEY_FILE}' of service '#{SERVICE}': the native library reported writing 48 characters, " \
                 "not the 44 a value of 5 bytes takes.", error.message
    assert_equal "\0" * 48, value
  end

  def test_decrypt_refuses_what_cant_be_a_value
    provider = key_file
    [nil, "A" * 39, "A" * 41, "A" * 42].each do |value|
      error = assert_raises(ArgumentError) { provider.decrypt(value) }
      assert_equal "Value malformed.", error.message
    end
    assert_empty @native.calls
  end

  def test_a_failed_decrypt_raises_the_mapped_error
    provider = key_file
    value = provider.encrypt(+"hello", "aad")

    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { provider.decrypt(value, "other") }
    @native.answer(:decrypt_wrapped, S::FILE_IO)
    error = assert_raises(HkdfGuard::CryptographicError) { wrapped.decrypt(value) }
    assert_instance_of IOError, error.cause
  end

  def test_open_probes_with_an_empty_plaintext
    key_file.open
    wrapped.open

    assert_equal [[:encrypt, SERVICE, KEY_FILE, AES], [:encrypt_wrapped, SERVICE, "payload-1", CHACHA]], @native.calls
    @native.answer(:encrypt, S::KEK_ACCESS_DENIED)
    error = assert_raises(HkdfGuard::CryptographicError) { key_file.open }
    assert_match(/this identity may not use the KEK/, error.message)
    assert_empty @logger.entries, "the probe's failure is the factory's to report"
  end

  def test_state_changes_are_logged_once_each
    provider = key_file
    @native.answer(:encrypt, S::SESSION_SUSPENDED, S::SESSION_SUSPENDED, S::ENCRYPTION_LIMIT_REACHED,
                   S::ENCRYPTION_LIMIT_REACHED, S::KEY_ROTATION_REQUIRED, S::KEY_ROTATION_REQUIRED,
                   S::PAYLOAD_EXPIRED, S::PAYLOAD_EXPIRED, S::PROVIDER_ERROR)

    9.times { assert_raises(HkdfGuard::CryptographicError) { provider.encrypt(+"x") } }
    provider.encrypt(+"x")
    provider.encrypt(+"x")

    assert_equal [15, 17, 18, 19, 16], @logger.event_ids
    assert_match(/Deploy a new key file at a higher version\.\z/, @logger.entries[2].message)
  end

  def test_a_suspension_logs_again_after_it_resumed
    provider = wrapped
    @native.answer(:encrypt_wrapped, S::SESSION_SUSPENDED)
    assert_raises(HkdfGuard::CryptographicError) { provider.encrypt(+"x") }
    provider.encrypt(+"x")
    @native.answer(:encrypt_wrapped, S::SESSION_SUSPENDED, S::KEY_ROTATION_REQUIRED)
    assert_raises(HkdfGuard::CryptographicError) { provider.encrypt(+"x") }
    assert_raises(HkdfGuard::EncryptionLimitReachedError) { provider.encrypt(+"x") }

    assert_equal [15, 16, 15, 18], @logger.event_ids
    assert_match(/The ring rotates to a new ephemeral key\.\z/, @logger.entries.last.message)
  end

  def test_without_a_logger_nothing_is_tracked
    provider = key_file(logger: nil)
    @native.answer(:encrypt, S::SESSION_SUSPENDED)
    assert_raises(HkdfGuard::CryptographicError) { provider.encrypt(+"x") }
    assert provider.encrypt(+"x")
  end

  def test_a_failing_logger_never_replaces_the_error
    logger = Object.new
    def logger.add(*) = raise("logger broke")
    provider = key_file(logger: logger)
    @native.answer(:encrypt, S::SESSION_SUSPENDED)

    assert_raises(HkdfGuard::CryptographicError) { provider.encrypt(+"x") }
    assert provider.encrypt(+"x"), "nor fails a call that succeeded"
  end

  def test_a_failed_release_is_logged_and_the_payload_still_wiped
    provider = wrapped
    @native.answer(:release_wrapped_key, S::SESSION_LIMIT_REACHED)
    provider.close

    assert_predicate provider, :payload_released?
    assert_equal [2], @logger.event_ids
    assert_match(/SessionMaxWrappedSessions|max_wrapped_sessions/, @logger.entries.first.message.exception.message)

    raising = wrapped
    @native.answer(:release_wrapped_key, -> { raise "native broke" })
    raising.close

    assert_predicate raising, :payload_released?
    assert_equal "native broke", @logger.entries.last.message.exception.message
  end
end
