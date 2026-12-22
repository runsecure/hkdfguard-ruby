# frozen_string_literal: true

require_relative "test_helper"

class DataEncryptionKeyTest < Minitest::Test
  include DekTest

  def test_round_trips_through_its_provider
    key = DekTest.key(CHACHA)
    plaintext = +"secret"
    value = key.encrypt(plaintext, "aad")

    assert_equal "\0" * 6, plaintext
    assert_equal "secret", key.decrypt(value, "aad").read
    assert_equal "", key.decrypt(key.encrypt(+"")).read
    assert_equal CHACHA, key.algorithm
    assert_equal 48, key.value_length(6)
  ensure
    key&.close
  end

  def test_requires_a_provider
    assert_raises(ArgumentError) { D::DataEncryptionKey.new(nil) }
  end

  def test_spans_carry_the_algorithm_and_lengths
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      key = DekTest.key
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION) do
        key.decrypt(key.encrypt(+"abc", "aa"), "aa")
      end
      encrypt = provider.named("hkdfguard.data_protection.key_wrapped_key.encrypt").first
      decrypt = provider.named("hkdfguard.data_protection.key_wrapped_key.decrypt").first

      assert_equal "Aes256Gcm", encrypt.attributes["hkdfguard.algorithm"]
      assert_equal 3, encrypt.events.first.last["hkdfguard.plaintext_length"]
      assert_equal 44, decrypt.events.first.last["hkdfguard.value_length"]
      assert_equal 2, decrypt.events.first.last["hkdfguard.aad_length"]
    ensure
      key&.close
    end
  end

  def test_plaintext_is_wiped_when_the_tracer_fails_first
    key = DekTest.key
    plaintext = +"secret"
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      provider.raise_on_start = RuntimeError.new("tracer down")
      assert_raises(RuntimeError) { key.encrypt(plaintext) }
    end

    assert_equal "\0" * 6, plaintext
  ensure
    key&.close
  end

  def test_the_limit_is_reported_quietly_and_still_raised
    key = DekTest.key(budget: M::EncryptionBudget.new(warning_threshold: 1, limit: 1))
    reports = []
    key.encryption_limit_reached = lambda do |error|
      reports << error
      raise "callback failed"
    end
    value = key.encrypt(+"x")

    assert_raises(HkdfGuard::EncryptionLimitReachedError) { key.encrypt(+"y") }
    assert_equal 1, reports.size
    assert_equal "x", key.decrypt(value).read
    key.encryption_limit_reached = nil

    assert_raises(HkdfGuard::EncryptionLimitReachedError) { key.encrypt(+"z") }
  ensure
    key&.close
  end

  def test_close_closes_the_provider_once
    provider = HkdfGuardTest::FakeKey.new
    key = D::DataEncryptionKey.new(provider)

    assert_equal "#<HkdfGuard::DataEncryptionKey::DataEncryptionKey Aes256Gcm>", key.inspect
    key.close
    key.close

    assert provider.closed
    assert_predicate key, :closed?
    assert_includes key.inspect, "closed"
  end
end
