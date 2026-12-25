# frozen_string_literal: true

require_relative "test_helper"

class ProtectedCacheTest < Minitest::Test
  include CacheTest
  include HkdfGuardTest::NameWithheld

  def setup
    @ring = HkdfGuardTest::FakeKeyRing.new
    @cache = C::ProtectedCache.new(@ring)
  end

  def test_round_trips_bytes_and_text
    @cache.add("Bytes", "\x00\xFFsecret".b)
    @cache.add("Text", +"héllo wörld")

    assert_equal "\x00\xFFsecret".b, @cache.decrypt_bytes("Bytes").read
    assert_equal "héllo wörld", @cache.decrypt("Text")
    assert_equal Encoding::UTF_8, @cache.decrypt("Text").encoding
  end

  def test_the_plaintext_is_wiped
    plaintext = +"secret"
    @cache.add("Name", plaintext)

    assert_equal "\0" * 6, plaintext
    duplicate = +"other"
    assert_raises(ArgumentError) { @cache.add("Name", duplicate) }
    assert_equal "\0" * 5, duplicate
  end

  def test_add_refuses_a_name_already_there_in_any_ascii_case_and_keeps_the_first
    @cache.add("Item", +"first")
    error = assert_raises(ArgumentError) { @cache.add("ITEM", +"second") }

    assert_equal "An item with that name has already been added.", error.message
    assert_equal "first", @cache.decrypt("item")
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      error = assert_raises(ArgumentError) { @cache.add("iTeM", +"third") }

      assert_equal "An item with the name 'iTeM' has already been added.", error.message
    end
  end

  # L12 (second review): the duplicate's name is in neither the log nor the span.
  def test_a_duplicate_add_logs_no_name
    logger = HkdfGuardTest::RecordingLogger.new
    cache = C::ProtectedCache.new(@ring, logger: logger)
    cache.add("PROD-DB-ADMIN", +"first")
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      assert_raises(ArgumentError) { cache.add("PROD-DB-ADMIN", +"second") }
      assert_name_withheld("PROD-DB-ADMIN", logger, tracer)
    end
  end

  def test_add_or_update_replaces
    @cache.add("Item", +"first")
    @cache.add_or_update("ITEM", +"second")

    assert_equal "second", @cache.decrypt("Item")
    @cache.add_or_update("New", +"value")

    assert_equal "value", @cache.decrypt("new")
  end

  def test_names_fold_ascii_case_only
    @cache.add("café", +"lower")
    @cache.add("CAFÉ", +"upper")

    assert_equal "lower", @cache.decrypt("CAFé")
    assert_equal "upper", @cache.decrypt("cafÉ")
  end

  def test_unknown_names_and_bounds
    assert_nil @cache.decrypt("missing")
    assert_nil @cache.decrypt_bytes("missing")
    assert_nil @cache.max_decrypted_length("missing")
    @cache.add("Name", "x" * 1000)

    assert_operator @cache.max_decrypted_length("Name"), :>=, 1000
  end

  def test_empty_values_and_nil_names_are_refused
    assert_raises(ArgumentError) { @cache.add("Empty", +"") }
    assert_raises(ArgumentError) { @cache.add_or_update("Empty", +"") }
    assert_nil @cache.decrypt("Empty")
    assert_raises(ArgumentError) { @cache.add(nil, +"x") }
    assert_raises(ArgumentError) { @cache.add_or_update(nil, +"x") }
    assert_raises(ArgumentError) { @cache.add("x", 42) }
  end

  def test_a_large_value_round_trips
    large = "ü" * 100_000
    @cache.add_or_update("Large", large.dup)

    assert_equal large, @cache.decrypt("Large")
  end

  def test_concurrent_adds_of_one_name_let_exactly_one_succeed
    results = Array.new(16) do |i|
      Thread.new do
        @cache.add("Same", "value #{i}")
        true
      rescue ArgumentError
        false
      end
    end.map(&:value)

    assert_equal 1, results.count(true)
  end

  def test_concurrent_adds_and_lookups_across_many_names
    Array.new(8) { |t| Thread.new { 25.times { |i| @cache.add("n#{t}-#{i}", "v#{t}-#{i}") } } }.each(&:join)

    8.times { |t| 25.times { |i| assert_equal "v#{t}-#{i}", @cache.decrypt("N#{t}-#{i}") } }
  end

  # Rotation

  def test_values_are_re_encrypted_on_rotation_and_outlive_the_old_key
    @cache.add("Name", +"value")
    old = @ring.current_version
    @ring.rotate
    @ring.retire(old)

    assert_equal "value", @cache.decrypt("Name")
  end

  def test_survives_many_rotations
    @cache.add("Name", +"value")
    10.times do
      old = @ring.current_version
      @ring.rotate
      @ring.retire(old)
    end

    assert_equal "value", @cache.decrypt("Name")
  end

  def test_a_value_that_fails_to_re_encrypt_keeps_its_key_and_is_logged
    @ring = HkdfGuardTest::FakeKeyRing.new
    logger = HkdfGuardTest::RecordingLogger.new
    cache = C::ProtectedCache.new(@ring, logger: logger)
    cache.add("Name", +"value")
    @ring.keys.fetch(@ring.current_version).define_singleton_method(:decrypt) { |*| raise HkdfGuard::CryptographicError, "no" }
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      HkdfGuardTest::RecordingTracerProvider.record do |tracer|
        @ring.rotate
        span = tracer.named(Names::RE_ENCRYPT).first

        assert_equal ["no"], span.exceptions.map(&:message)
      end
      assert_equal [[1, { "hkdfguard.operation.name" => Names::RE_ENCRYPT, "hkdfguard.result" => "error" }]],
                   meter.counters.fetch("hkdfguard.cache.operations").adds
    end
    assert_equal [2], logger.event_ids
  end

  def test_a_ring_that_never_notifies_leaves_values_under_a_retired_key_unreadable
    ring = HkdfGuardTest::FakeKeyRing.new
    ring.define_singleton_method(:add_rotation_callback) { |&_block| nil }
    cache = C::ProtectedCache.new(ring)
    cache.add("Name", +"value")
    ring.rotate
    ring.retire(1)

    assert_raises(HkdfGuard::KeyNotFoundError) { cache.decrypt("Name") }
  end

  def test_with_a_real_key_ring
    ring = HkdfGuardTest::Secrets.ring([1])
    cache = C::ProtectedCache.new(ring)
    cache.add("Name", +"value")
    ring.add(2, HkdfGuardTest::Secrets.key)

    assert_equal "value", cache.decrypt("Name")
  ensure
    ring&.close
  end

  # Telemetry

  def test_spans_metrics_and_logs
    logger = HkdfGuardTest::RecordingLogger.new
    cache = C::ProtectedCache.new(@ring, logger: logger)
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      HkdfGuardTest::RecordingTracerProvider.record do |tracer|
        HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
          cache.add("Name", +"value")
          assert_raises(ArgumentError) { cache.add("Name", +"again") }
          cache.add_or_update("Name", +"new value")
        end
        add = tracer.named(Names::ADD).first

        assert_equal [["hkdfguard.sensitive_operation",
                       { "hkdfguard.operation.name" => Names::ADD, "hkdfguard.name" => "Name",
                         "hkdfguard.plaintext_length" => 5 }]], add.events
        assert_equal 1, tracer.named(Names::ADD).last.exceptions.size
        assert_equal 1, tracer.named(Names::ADD_OR_UPDATE).size
      end
      results = meter.counters.fetch("hkdfguard.cache.operations").adds.map { |_, tags| tags.values }

      assert_equal [[Names::ADD, "success"], [Names::ADD, "error"], [Names::ADD_OR_UPDATE, "success"]], results
    end
    # "completed" is logged only for what did: not for the refused add.
    assert_equal [1, 2, 1], logger.event_ids
  end

  def test_each_decrypt_is_counted_by_its_result_and_a_failed_one_logged
    logger = HkdfGuardTest::RecordingLogger.new
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = C::ProtectedCache.new(ring, logger: logger)
    cache.add("Name", +"value")
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      assert_equal "value", cache.decrypt("name")
      assert_nil cache.decrypt("absent")
      ring.retire(ring.current_version)
      assert_raises(HkdfGuard::KeyNotFoundError) { cache.decrypt("Name") }

      results = meter.counters.fetch("hkdfguard.cache.operations").adds.map { |_, tags| tags.values }

      assert_equal [[Names::DECRYPT, "success"], [Names::DECRYPT, "not_found"], [Names::DECRYPT, "error"]], results
    end
    assert_equal [2], logger.event_ids
    assert_match(/\A#{Regexp.escape(Names::DECRYPT)} failed\./, logger.entries.last.message)
    refute_includes logger.entries.last.message, "Name"
  end

  def test_without_sensitive_logging_nothing_is_logged_but_failures
    logger = HkdfGuardTest::RecordingLogger.new
    cache = C::ProtectedCache.new(@ring, logger: logger)
    cache.add("Name", +"value")
    assert_raises(ArgumentError) { cache.add_or_update("Name", +"") }

    assert_equal [2], logger.event_ids
  end
end
