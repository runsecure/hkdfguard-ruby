# frozen_string_literal: true

require_relative "test_helper"

class AeadSessionTest < Minitest::Test
  include ManagedTest

  def session(algorithm = AES, budget: M::EncryptionBudget.new, logger: nil, dek: ManagedTest.dek)
    M::AeadSession.send(:create, algorithm, dek, budget, logger: logger)
  end

  def test_create_is_private
    assert_raises(NoMethodError) { M::AeadSession.create(AES, ManagedTest.dek, M::EncryptionBudget.new) }
  end

  # L27 pattern (second review): a kill while the session is made still closes the DEK.
  def test_a_kill_during_create_closes_the_dek
    dek = ManagedTest.dek
    M::AeadSession.stub(:new, ->(*) { Thread.current.kill }) do
      Thread.new { session(AES, dek: dek) }.join
    end

    assert_predicate dek, :closed?
  end

  def test_create_refuses_bad_keys_and_closes_them
    [HkdfGuard::SecretBuffer.new(32), ManagedTest.dek.truncate(31)].each do |dek|
      assert_raises(ArgumentError) { session(dek: dek) }
      assert_predicate dek, :closed?
    end
    assert_equal "The key must not be empty or all zero.",
                 assert_raises(ArgumentError) { session(dek: HkdfGuard::SecretBuffer.new(32)) }.message
    assert_equal "The key must be exactly 32 bytes.",
                 assert_raises(ArgumentError) { session(dek: HkdfGuard::SecretBuffer.from(+"x" * 16)) }.message
    error = assert_raises(ArgumentError) { session(dek: "k" * 32) }

    assert_equal "The key must be a HkdfGuard::SecretBuffer.", error.message
    dek = ManagedTest.dek
    assert_raises(ArgumentError) { session(3, dek: dek) }
    assert_predicate dek, :closed?
    assert_raises(ArgumentError) { session(budget: nil) }
  end

  def test_aes_keeps_the_dek_and_chacha_keeps_only_k_chacha
    dek = ManagedTest.vector_dek
    aes = session(AES, dek: dek)

    assert_same dek, aes.send(:key)
    dek = ManagedTest.vector_dek
    chacha = session(CHACHA, dek: dek)

    assert_predicate dek, :closed?
    assert_equal HkdfGuardTest.vectors.dig("chachapoly_key", "key"), chacha.send(:key).read.unpack1("H*")
  ensure
    aes&.close
    chacha&.close
  end

  def test_seal_and_open_round_trip_and_leave_plaintext_to_the_caller
    [AES, CHACHA].each do |algorithm|
      s = session(algorithm)
      plaintext = "data".b
      sealed = s.seal(plaintext, "aad")

      assert_equal 4 + 28, sealed.bytesize
      assert_equal "data", plaintext
      assert_equal "data", s.open(sealed, "aad").read
      assert_raises(HkdfGuard::AuthenticationTagMismatchError) { s.open(sealed, "other") }
      assert_equal "", s.open(s.seal("".b, ""), "").read
    ensure
      s&.close
    end
  end

  def test_open_refuses_short_input
    s = session

    assert_equal "Ciphertext too short.", assert_raises(ArgumentError) { s.open("x" * 27, "") }.message
  ensure
    s&.close
  end

  def test_a_bad_nonce_source_fails
    s = M::AeadSession.send(:create, AES, ManagedTest.dek, M::EncryptionBudget.new, nonce_source: ->(_size) { "short" })

    assert_raises(HkdfGuard::CryptographicError) { s.seal("x".b, "") }
  ensure
    s&.close
  end

  def test_the_pool_grows_to_the_peak_and_reuses_contexts
    s = session

    assert_equal 1, s.instance_count
    held = [s.send(:rent, :encrypt), s.send(:rent, :encrypt), s.send(:rent, :decrypt)]

    assert_equal 3, s.instance_count
    assert_equal 0, s.idle_instance_count
    s.send(:give_back, :encrypt, held[0])
    s.send(:give_back, :encrypt, held[1])
    s.send(:give_back, :decrypt, held[2])

    assert_equal 3, s.idle_instance_count
    10.times { s.open(s.seal("x".b, ""), "") }

    assert_equal 3, s.instance_count
  ensure
    s&.close
  end

  def test_concurrent_use_is_safe
    s = session(CHACHA)
    results = Array.new(8) do |i|
      Thread.new { Array.new(50) { |j| s.open(s.seal("#{i}-#{j}".b, "a"), "a").read } }
    end.flat_map(&:value)

    assert_equal 400, results.uniq.size
    assert_operator s.idle_instance_count, :>=, 2
  ensure
    s&.close
  end

  def test_close_wipes_the_key_and_refuses_further_use
    s = session
    held = s.send(:rent, :decrypt)

    assert_equal "#<HkdfGuard::CryptoProvider::Managed::AeadSession Aes256Gcm>", s.inspect
    s.close
    s.close

    assert_predicate s, :closed?
    assert_predicate s.send(:key), :closed?
    assert_nil s.seal("x".b, "")
    assert_nil s.open("x" * 28, "")
    s.send(:give_back, :decrypt, held)

    assert_equal 0, s.idle_instance_count
    assert_equal "#<HkdfGuard::CryptoProvider::Managed::AeadSession Aes256Gcm closed>", s.inspect
  end

  def test_spans_carry_the_algorithm_and_sensitive_lengths
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      s = session(CHACHA)
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CRYPTO_PROVIDER_MANAGED) do
        s.open(s.seal("abc".b, "aa"), "aa")
      end
      assert_raises(HkdfGuard::AuthenticationTagMismatchError) { s.open("x" * 28, "") }
      encrypt = provider.named("hkdfguard.crypto_provider_managed.encrypt").first
      decrypts = provider.named("hkdfguard.crypto_provider_managed.decrypt")

      assert_equal "ChaCha20Poly1305", encrypt.attributes["hkdfguard.algorithm"]
      assert_equal "HkdfGuard.CryptoProvider.Managed", encrypt.scope
      assert_equal({ "hkdfguard.operation.name" => "hkdfguard.crypto_provider_managed.encrypt",
                     "hkdfguard.plaintext_length" => 3, "hkdfguard.aad_length" => 2 }, encrypt.events.first.last)
      assert_equal 31, decrypts.first.events.first.last["hkdfguard.ciphertext_length"]
      assert_equal(["HkdfGuard::AuthenticationTagMismatchError"], decrypts.last.exceptions.map { |e| e.class.name })
    ensure
      s&.close
    end
  end

  def test_the_budget_warning_is_an_event_and_a_log
    logger = HkdfGuardTest::RecordingLogger.new
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      s = session(budget: M::EncryptionBudget.new(warning_threshold: 2, limit: 3), logger: logger)
      3.times { s.seal("x".b, "") }
      assert_raises(HkdfGuard::EncryptionLimitReachedError) { s.seal("x".b, "") }
      events = provider.named("hkdfguard.crypto_provider_managed.encrypt").flat_map(&:event_names)

      assert_equal ["hkdfguard.encryption_budget_warning"], events
      assert_equal [10], logger.event_ids
      assert_equal 1, s.idle_instance_count
    ensure
      s&.close
    end
  end
end
