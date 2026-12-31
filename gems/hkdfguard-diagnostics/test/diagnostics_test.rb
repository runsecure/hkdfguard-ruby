# frozen_string_literal: true

require "test_helper"

class DiagnosticsTest < Minitest::Test
  include HkdfGuard::Diagnostics

  def test_scope_names_match_every_port
    assert_equal "HkdfGuard", Telemetry::ROOT.source_name
    assert_equal "HkdfGuard.Cache", Telemetry::CACHE.source_name
    assert_equal "HkdfGuard.DataEncryptionKey", Telemetry::DATA_PROTECTION.source_name
    assert_equal "HkdfGuard.EncryptedConfiguration", Telemetry::ENCRYPTED_CONFIGURATION.source_name
    assert_equal "HkdfGuard.CryptoProvider.Managed", Telemetry::CRYPTO_PROVIDER_MANAGED.source_name
  end

  def test_names_match_every_port
    assert_equal "hkdfguard.cache.re_encrypt", ActivityNames::Cache::RE_ENCRYPT
    assert_equal "hkdfguard.data_protection.format.get_max_decrypted_length",
                 ActivityNames::DataProtection::FORMAT_PROVIDER_GET_MAX_DECRYPTED_LENGTH
    assert_equal "hkdfguard.crypto_provider_managed.decrypt", ActivityNames::CryptoProviderManaged::DECRYPT
    assert_equal "hkdfguard.encrypted_configuration.decrypt", ActivityNames::EncryptedConfiguration::DECRYPT
    assert_equal "hkdfguard.key_ring.became_current", AttributeNames::KEY_RING_BECAME_CURRENT
    assert_equal "hkdfguard.encryption_budget_warning", EventNames::ENCRYPTION_BUDGET_WARNING
    assert_equal "hkdfguard.cache.operations", MetricNames::Cache::OPERATIONS
  end

  def test_shared_flag_is_shared_and_crypto_provider_managed_flag_is_its_own
    HkdfGuardTest.with_sensitive_logging(Telemetry::CACHE) do
      assert Telemetry::ROOT.enable_sensitive_logging
      assert Telemetry::DATA_PROTECTION.enable_sensitive_logging
      assert Telemetry::ENCRYPTED_CONFIGURATION.enable_sensitive_logging
      refute Telemetry::CRYPTO_PROVIDER_MANAGED.enable_sensitive_logging
    end
    refute Telemetry::ROOT.enable_sensitive_logging
    HkdfGuardTest.with_sensitive_logging(Telemetry::CRYPTO_PROVIDER_MANAGED) do
      refute Telemetry::ROOT.enable_sensitive_logging
      assert Telemetry::CRYPTO_PROVIDER_MANAGED.enable_sensitive_logging
    end
  end

  def test_in_span_records_and_reraises_an_exception
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      error = assert_raises(ArgumentError) { Telemetry::CACHE.in_span("x") { raise ArgumentError, "bad" } }
      span = provider.spans.first

      assert_equal "x", span.name
      assert_equal "HkdfGuard.Cache", span.scope
      assert_equal [error], span.exceptions
      assert_equal "bad", span.status.description
      assert span.finished
    end
  end

  def test_in_span_returns_the_block_value_and_makes_the_span_current
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      result = Telemetry::ROOT.in_span("outer") { Telemetry::ROOT.in_span("inner") { 42 } }

      assert_equal 42, result
      assert_same provider.named("outer").first, provider.named("inner").first.parent
    end
  end

  def test_in_span_finishes_nothing_when_starting_fails
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      provider.raise_on_start = RuntimeError.new("listener")
      assert_raises(RuntimeError) { Telemetry::ROOT.in_span("x") { flunk } }
    end
  end

  def test_details_in_the_block_are_worked_out_only_when_logged
    calls = 0
    details = lambda do
      calls += 1
      { "hkdfguard.plaintext.length" => 5 }
    end
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      Telemetry::DATA_PROTECTION.in_span("op") do |span|
        Telemetry::DATA_PROTECTION.log_sensitive_operation(span, "op", AttributeNames::NAME => "n", &details)
      end

      assert_equal 0, calls
      HkdfGuardTest.with_sensitive_logging(Telemetry::DATA_PROTECTION) do
        Telemetry::DATA_PROTECTION.in_span("op") do |span|
          Telemetry::DATA_PROTECTION.log_sensitive_operation(span, "op", AttributeNames::NAME => "n", &details)
        end
      end

      assert_equal 1, calls
      assert_equal({ "hkdfguard.operation.name" => "op", "hkdfguard.name" => "n", "hkdfguard.plaintext.length" => 5 },
                   provider.spans.last.events.first.last)
    end
  end

  def test_record_exception_is_nil_safe
    assert_nil ComponentTelemetry.record_exception(nil, RuntimeError.new)
  end

  def test_sensitive_operation_event_only_when_enabled
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      Telemetry::DATA_PROTECTION.in_span("op") do |span|
        Telemetry::DATA_PROTECTION.log_sensitive_operation(span, "op", AttributeNames::NAME => "n")
      end

      assert_empty provider.spans.last.events
      HkdfGuardTest.with_sensitive_logging(Telemetry::DATA_PROTECTION) do
        Telemetry::DATA_PROTECTION.in_span("op") do |span|
          Telemetry::DATA_PROTECTION.log_sensitive_operation(span, "op", AttributeNames::NAME => "n")
        end
        Telemetry::DATA_PROTECTION.log_sensitive_operation(nil, "op")
      end
      name, attributes = provider.spans.last.events.first

      assert_equal EventNames::SENSITIVE_OPERATION, name
      assert_equal({ "hkdfguard.operation.name" => "op", "hkdfguard.name" => "n" }, attributes)
    end
  end

  def test_meter_is_nil_without_a_metrics_api_and_cache_metrics_do_nothing
    assert_nil Telemetry::CACHE.meter
    assert_nil CacheMetrics.record(ActivityNames::Cache::ADD, Results::SUCCESS)
  end

  def test_cache_metrics_count_on_the_cache_meter
    HkdfGuardTest::RecordingMeterProvider.record do |provider|
      CacheMetrics.record(ActivityNames::Cache::ADD, Results::SUCCESS)
      counter = provider.counters.fetch("hkdfguard.cache.operations")

      assert_equal ["HkdfGuard.Cache"], provider.scopes
      assert_equal "{operation}", counter.unit
      assert_equal [[1, { "hkdfguard.operation.name" => "hkdfguard.cache.add", "hkdfguard.result" => "success" }]],
                   counter.adds
    end
  end
end
