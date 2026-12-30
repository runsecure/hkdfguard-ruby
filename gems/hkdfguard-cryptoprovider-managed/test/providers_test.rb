# frozen_string_literal: true

require_relative "test_helper"

class InMemoryCryptoProviderTest < Minitest::Test
  include ManagedTest

  def test_a_random_key_round_trips_under_each_algorithm
    [AES, CHACHA, 1, "ChaCha20Poly1305"].each do |algorithm|
      provider = M::InMemoryCryptoProvider.create(algorithm)
      plaintext = +"secret"
      value = provider.encrypt(plaintext, "aad")

      assert_equal "\0" * 6, plaintext
      assert HkdfGuard::Abstractions::AeadValue.canonical?(value)
      assert_equal 48, value.bytesize
      assert_equal "secret", provider.decrypt(value, "aad").read
      assert_equal "", provider.decrypt(provider.encrypt(+""), "").read
      assert_equal 2, provider.encryption_count
    ensure
      provider&.close
    end
  end

  def test_a_key_refuses_marshal
    provider = M::InMemoryCryptoProvider.create(AES)

    error = assert_raises(TypeError) { Marshal.dump(provider) }
    assert_equal "HkdfGuard::CryptoProvider::Managed::InMemoryCryptoProvider holds secret material and can't be " \
                 "marshalled.", error.message
  ensure
    provider&.close
  end

  def test_two_keys_never_read_each_other
    one = M::InMemoryCryptoProvider.create(AES)
    two = M::InMemoryCryptoProvider.create(AES)

    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { two.decrypt(one.encrypt(+"x")) }
  ensure
    one&.close
    two&.close
  end

  def test_lengths
    provider = M::InMemoryCryptoProvider.create(AES)

    assert_equal 40, provider.value_length(0)
    assert_equal 5, provider.max_plaintext_length(44)
  ensure
    provider&.close
  end

  def test_closed_provider_refuses_and_still_wipes_plaintext
    provider = M::InMemoryCryptoProvider.create(CHACHA)
    value = provider.encrypt(+"x")
    session = provider.send(:session)

    assert_equal "#<HkdfGuard::CryptoProvider::Managed::InMemoryCryptoProvider ChaCha20Poly1305>", provider.inspect
    provider.close
    provider.close
    plaintext = +"secret"

    assert_raises(HkdfGuard::ObjectDisposedError) { provider.encrypt(plaintext) }
    assert_equal "\0" * 6, plaintext
    assert_raises(HkdfGuard::ObjectDisposedError) { provider.decrypt(value) }
    assert_predicate session, :closed?
    assert_equal "#<HkdfGuard::CryptoProvider::Managed::InMemoryCryptoProvider ChaCha20Poly1305 closed>",
                 provider.inspect
  end

  def test_a_session_closed_underneath_refuses
    provider = M::InMemoryCryptoProvider.create(AES)
    value = provider.encrypt(+"x")
    provider.send(:session).close

    assert_raises(HkdfGuard::ObjectDisposedError) { provider.encrypt(+"x") }
    assert_raises(HkdfGuard::ObjectDisposedError) { provider.decrypt(value) }
    refute_predicate provider, :closed?
  end

  def test_encryption_stops_at_the_budget
    provider = M::InMemoryCryptoProvider.send(:from_dek, AES, ManagedTest.dek,
                                              budget: M::EncryptionBudget.new(warning_threshold: 1, limit: 1))
    value = provider.encrypt(+"x")

    assert_raises(HkdfGuard::EncryptionLimitReachedError) { provider.encrypt(+"y") }
    assert_equal "x", provider.decrypt(value).read
  ensure
    provider&.close
  end

  def test_cannot_be_built_with_new
    assert_raises(NoMethodError) { M::InMemoryCryptoProvider.new(AES, ManagedTest.dek, M::EncryptionBudget.new) }
  end
end

class ManagedCryptoProviderFactoryTest < Minitest::Test
  include ManagedTest

  def test_mints_ephemeral_keys_only
    factory = M::ManagedCryptoProviderFactory.new
    provider = factory.create_ephemeral(CHACHA)

    assert_equal CHACHA, provider.algorithm
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { factory.open_key_file("svc", "/k/v1.key", AES) }

    assert_equal "Key file '/k/v1.key' can't be opened: only the native library reads key files. " \
                 "Use HkdfGuard::Native's NativeCryptoProviderFactory.", error.message
    assert_raises(HkdfGuard::PlatformNotSupportedError) { factory.create_native_ephemeral("svc", AES) }
  ensure
    provider&.close
  end

  def test_passes_its_logger_to_each_key
    logger = HkdfGuardTest::RecordingLogger.new
    provider = M::ManagedCryptoProviderFactory.new(logger: logger).create_ephemeral(AES)

    assert_same logger, provider.send(:session).instance_variable_get(:@logger)
  ensure
    provider&.close
  end

  def test_a_chosen_dek_and_the_session_and_key_are_private
    assert_raises(NoMethodError) { M::InMemoryCryptoProvider.from_dek(AES, ManagedTest.dek) }
    provider = M::InMemoryCryptoProvider.create(AES)

    assert_raises(NoMethodError) { provider.session }
    assert_raises(NoMethodError) { provider.send(:session).key }
  ensure
    provider&.close
  end
end
