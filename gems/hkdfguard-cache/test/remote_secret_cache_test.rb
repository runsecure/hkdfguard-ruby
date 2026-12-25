# frozen_string_literal: true

require_relative "test_helper"
require "timeout"

class RemoteSecretCacheTest < Minitest::Test
  include CacheTest

  EXACT = C::SecretNameMatching::EXACT
  IGNORE = C::SecretNameMatching::IGNORE_ASCII_CASE

  def test_a_miss_fetches_once_then_every_lookup_is_served_from_the_cache
    cache = remote
    cache.set("item", "value")

    assert_operator cache.max_decrypted_length("item"), :>=, 5
    assert_equal "value", cache.decrypt("item")
    assert_equal "value".b, cache.decrypt_bytes("item").read
    assert_equal ["item"], cache.fetches
    assert_inspect_hides cache, "item"
  end

  def test_a_message_names_a_secret_only_with_sensitive_logging_on
    names = C::LoggedNames

    assert_equal ["a secret", "x [name withheld] y [name withheld]", "Name", "Name"],
                 [names.secret("Db"), names.withhold("x db y DB", "Db"), names.withhold("Name", nil),
                  names.withhold("Name", "")]
    assert_equal "S answered a request for a secret with another secret's name.", names.mismatch("S", "Db", "Other")
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_equal ["secret 'Db'", "x db", "S answered a request for secret 'Db' with 'Other'."],
                   [names.secret("Db"), names.withhold("x db", "Db"), names.mismatch("S", "Db", "Other")]
    end
  end

  def test_ignore_ascii_case_spellings_share_one_entry_and_one_fetch
    cache = remote(IGNORE)
    cache.set("Db-Password", "value")

    assert_equal "value", cache.decrypt("db-password")
    assert_equal "value", cache.decrypt("DB-PASSWORD")
    assert_equal ["db-password"], cache.fetches
  end

  def test_exact_spellings_are_separate_entries_fetched_by_their_own_spelling
    cache = remote
    cache.set("prod/Db", "upper")
    cache.set("prod/db", "lower")

    assert_equal "upper", cache.decrypt("prod/Db")
    assert_equal "lower", cache.decrypt("prod/db")
    assert_nil cache.decrypt("PROD/DB")
    assert_equal "upper", cache.decrypt("prod/Db")
    assert_equal ["prod/Db", "prod/db", "PROD/DB"], cache.fetches
  end

  def test_the_case_marker_is_refused_only_under_exact_matching
    cache = remote

    assert_nil cache.decrypt("prod/!db")
    assert_empty cache.fetches

    cache = remote(IGNORE)
    cache.set("bang!", "value")

    assert_equal "value", cache.decrypt("bang!")
  end

  def test_entry_names_round_trip_and_hold_no_upper_case
    ["prod/Db", "ALLCAPS", "a/B_c+D=e.F@g-H", "nocaps"].each do |name|
      entry = C::RemoteSecretCache.entry_name(name)

      refute_match(/[A-Z]/, entry)
      assert_equal name, C::RemoteSecretCache.secret_name(entry)
    end
    assert_equal "prod/!db", C::RemoteSecretCache.entry_name("prod/Db")
  end

  def test_an_invalid_name_is_missing_without_a_fetch
    cache = remote

    assert_nil cache.decrypt("Connection:Strings")
    assert_nil cache.decrypt_bytes("Connection:Strings")
    assert_nil cache.max_decrypted_length("Connection:Strings")
    assert_empty cache.fetches
    [nil, 42].each { |name| assert_raises(ArgumentError) { cache.decrypt(name) } }
  end

  def test_a_miss_is_remembered_for_its_lifetime_then_fetched_again
    clock = ManualClock.new
    cache = remote(clock: clock.to_proc)

    assert_nil cache.decrypt("later")
    cache.set("later", "now here")
    clock.advance(C::RemoteSecretCache::DEFAULT_MISS_LIFETIME - 1)

    assert_nil cache.decrypt("later")
    assert_nil cache.max_decrypted_length("later")
    assert_equal 1, cache.fetches.size
    assert_equal 1, cache.remembered_miss_count

    clock.advance(1)

    assert_equal "now here", cache.decrypt("later")
    assert_equal 2, cache.fetches.size
    assert_equal 0, cache.remembered_miss_count
  end

  def test_a_miss_lifetime_of_zero_remembers_nothing
    cache = remote(miss_lifetime: 0)

    2.times { assert_nil cache.decrypt("later") }
    assert_equal 2, cache.fetches.size
    assert_equal 0, cache.remembered_miss_count
  end

  def test_the_miss_lifetime_and_other_arguments_are_checked
    assert_equal 30, remote.miss_lifetime
    assert_equal 3600, remote(miss_lifetime: 3600).miss_lifetime
    [-1, 3600.001, "30", nil].each { |bad| assert_raises(ArgumentError) { remote(miss_lifetime: bad) } }
    assert_raises(ArgumentError) { FakeRemoteSecretCache.new(nil, EXACT) }
    assert_raises(ArgumentError) { FakeRemoteSecretCache.new(HkdfGuardTest::FakeKeyRing.new, :sometimes) }
  end

  def test_remembered_misses_are_bounded
    clock = ManualClock.new
    cache = remote(clock: clock.to_proc)
    limit = C::RemoteSecretCache::MAX_REMEMBERED_MISSES

    (limit + 10).times { |i| assert_nil cache.decrypt("absent-#{i}") }

    assert_equal limit, cache.remembered_miss_count
    fetches = cache.fetches.size

    assert_nil cache.decrypt("absent-#{limit + 5}")
    assert_equal fetches + 1, cache.fetches.size

    clock.advance(C::RemoteSecretCache::DEFAULT_MISS_LIFETIME)

    assert_nil cache.decrypt("absent-new")
    assert_equal 1, cache.remembered_miss_count
  end

  def test_an_empty_value_is_missing
    cache = remote(miss_lifetime: 0)
    cache.on_fetch = ->(_, sink) { sink.set_bytes(+"") }

    assert_nil cache.decrypt("empty")
    cache.on_fetch = ->(_, sink) { sink.set_text(HkdfGuard::SecretBuffer.new(0)) }

    assert_nil cache.decrypt("empty")
  end

  def test_set_bytes_stores_the_bytes_and_wipes_them
    cache = remote
    given = +"\x01\x02\x03"
    cache.on_fetch = ->(_, sink) { sink.set_bytes(given) }

    assert_equal "\x01\x02\x03".b, cache.decrypt_bytes("binary").read
    assert_equal "\0\0\0", given
  end

  def test_a_large_value_round_trips
    large = "é-秘密-" * 1500
    cache = remote
    cache.set("large", large)

    assert_operator cache.max_decrypted_length("large"), :>=, large.bytesize
    assert_equal large, cache.decrypt("large")
  end

  def test_setting_a_second_value_raises_and_nothing_is_cached
    cache = remote
    cache.on_fetch = lambda do |_, sink|
      sink.set_text(+"first")
      sink.set_text(+"second")
    end

    assert_raises(HkdfGuard::InvalidOperationError) { cache.decrypt("item") }
    cache.on_fetch = nil

    assert_nil cache.decrypt("item")
  end

  def test_a_sink_kept_past_its_fetch_refuses_every_value
    cache = remote
    kept = nil
    cache.on_fetch = ->(_, sink) { kept = sink }

    assert_nil cache.decrypt("item")
    bytes = +"\x09"
    assert_raises(HkdfGuard::InvalidOperationError) { kept.set_bytes(bytes) }
    assert_equal "\0", bytes
    assert_raises(HkdfGuard::InvalidOperationError) { kept.set_text(+"late") }

    cache.on_fetch = lambda do |_, sink|
      kept = sink
      raise Timeout::Error, "unreachable"
    end

    assert_raises(Timeout::Error) { cache.decrypt("other-item") }
    assert_raises(HkdfGuard::InvalidOperationError) { kept.set_text(+"late") }
  end

  def test_a_fetch_failure_propagates_and_is_retried_on_the_next_lookup
    cache = remote
    cache.on_fetch = ->(*) { raise Timeout::Error, "unreachable" }

    assert_raises(Timeout::Error) { cache.decrypt("item") }
    cache.on_fetch = nil
    cache.set("item", "value")

    assert_equal "value", cache.decrypt("item")
    assert_equal 2, cache.fetches.size
  end

  def test_concurrent_misses_on_one_name_share_one_fetch_and_its_result
    cache = remote
    release = Queue.new
    cache.on_fetch = lambda do |_, sink|
      release.pop
      sink.set_text(+"value")
    end
    lookups = Array.new(8) { Thread.new { cache.decrypt("shared") } }
    sleep 0.2
    release << true

    assert_equal ["value"] * 8, lookups.map(&:value)
    assert_equal ["shared"], cache.fetches
  end

  def test_concurrent_misses_all_see_the_shared_fetchs_error
    cache = remote
    release = Queue.new
    cache.on_fetch = lambda do |*|
      release.pop
      raise Timeout::Error, "unreachable"
    end
    lookups = Array.new(4) do
      Thread.new do
        cache.decrypt("shared")
      rescue Timeout::Error => e
        e
      end
    end
    sleep 0.2
    release << true

    assert_equal([Timeout::Error] * 4, lookups.map { |thread| thread.value.class })
    assert_equal 1, cache.fetches.size
  end

  def test_a_fetch_ended_by_a_non_standard_error_releases_its_waiters
    cache = remote
    release = Queue.new
    cache.on_fetch = lambda do |*|
      release.pop
      throw :abandoned
    end
    starter = Thread.new { catch(:abandoned) { cache.decrypt("shared") } }
    sleep 0.1
    waiter = Thread.new { cache.decrypt("shared") }
    sleep 0.1
    release << true

    assert_nil starter.value
    assert_nil waiter.value
  end

  def test_with_sensitive_logging_a_fetch_logs_the_secrets_own_name_and_a_failure_logs_an_error
    logger = HkdfGuardTest::RecordingLogger.new
    cache = remote(logger: logger)
    cache.set("prod/Item", "never-logged")
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_equal "never-logged", cache.decrypt("prod/Item")
      cache.on_fetch = ->(*) { raise Timeout::Error, "boom" }
      assert_raises(Timeout::Error) { cache.decrypt("other") }
    end

    # A fetch logs the name it read once it has: the failed one only its failure, and only once.
    assert_equal [1, 2], logger.event_ids
    assert(logger.entries.map { |entry| entry.message.to_s }.any? { |message| message.include?("prod/Item") })
    refute(logger.entries.map { |entry| entry.message.to_s }.any? { |message| message.include?("never-logged") })
  end

  def test_without_a_logger_fetches_and_failures_still_work_with_sensitive_logging
    cache = remote(IGNORE)
    cache.set("item", "value")
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_equal "value", cache.decrypt("item")
      cache.on_fetch = ->(*) { raise Timeout::Error, "boom" }
      assert_raises(Timeout::Error) { cache.decrypt("other") }
    end
  end

  def test_each_fetch_is_a_populate_span_counted_by_its_result
    cache = remote
    cache.set("item", "value")
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      HkdfGuardTest::RecordingTracerProvider.record do |tracer|
        cache.decrypt("item")
        cache.decrypt("absent")
        cache.on_fetch = ->(*) { raise Timeout::Error, "boom" }
        assert_raises(Timeout::Error) { cache.decrypt("broken") }

        assert_equal 3, tracer.named(Names::POPULATE).size
      end
      results = meter.counters.fetch("hkdfguard.cache.operations").adds.map { |_, tags| tags.values }

      # Each lookup's fetch, then the lookup itself.
      assert_equal(%w[success not_found error].flat_map { |r| [[Names::POPULATE, r], [Names::DECRYPT, r]] }, results)
    end
  end

  def test_a_fetch_that_finds_nothing_still_logs_its_name
    logger = HkdfGuardTest::RecordingLogger.new
    cache = remote(logger: logger)

    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) { assert_nil cache.decrypt("absent") }

    assert_equal [1], logger.event_ids
  end

  def test_a_cached_value_that_doesnt_decrypt_is_logged
    logger = HkdfGuardTest::RecordingLogger.new
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring, logger: logger)
    cache.set("item", "value")
    cache.decrypt("item")
    ring.keys.fetch(ring.current_version).define_singleton_method(:decrypt) { |*| raise HkdfGuard::CryptographicError, "no" }

    assert_raises(HkdfGuard::CryptographicError) { cache.decrypt("item") }
    assert_equal [2], logger.event_ids
    assert_match(/#{Regexp.escape(Names::DECRYPT)} failed\./, logger.entries.last.message)
  end

  def test_the_base_class_requires_a_name_rule_and_a_fetch
    cache = C::RemoteSecretCache.new(HkdfGuardTest::FakeKeyRing.new, EXACT)

    assert_raises(NotImplementedError) { cache.decrypt("item") }
    cache.define_singleton_method(:valid_name?) { |_| true }

    assert_raises(NotImplementedError) { cache.decrypt("item") }
  end

  # Key retirement

  def retire(ring)
    old = ring.current_version
    ring.rotate
    ring.retire(old)
  end

  def test_a_value_under_a_retired_key_is_fetched_again_under_the_current_key
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.set("item", "value")

    assert_equal "value", cache.decrypt("item")
    retire(ring)

    assert_equal "value", cache.decrypt("item")
    assert_equal "value", cache.decrypt("item")
    assert_equal %w[item item], cache.fetches
  end

  def test_the_length_of_a_value_under_a_retired_key_is_that_of_the_value_fetched_again
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.set("item", "short")

    assert_equal "short", cache.decrypt("item")
    cache.set("item", "x" * 200)
    retire(ring)

    assert_operator cache.max_decrypted_length("item"), :>=, 200
    assert_equal "x" * 200, cache.decrypt("item")
    assert_equal 2, cache.fetches.size
  end

  def test_one_refetch_restores_every_key_of_the_secret
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.on_fetch = ->(_, sink) { sink.set_bytes_with_json_keys(+'{"a":"one","b":"two"}') }

    assert_equal "one", cache.decrypt("app#a")
    assert_equal "two", cache.decrypt("app#b")
    retire(ring)

    assert_equal "one", cache.decrypt("app#a")
    assert_equal "two", cache.decrypt("app#b")
    assert_equal 2, cache.fetches.size
  end

  def test_a_secret_deleted_since_it_was_cached_is_missing_once_its_key_retires
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.set("item", "value")

    assert_equal "value", cache.decrypt("item")
    cache.on_fetch = ->(*) {}
    retire(ring)

    assert_nil cache.decrypt("item")
    assert_nil cache.max_decrypted_length("item")
  end

  def test_a_failed_refetch_raises_and_the_next_lookup_fetches_again
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.set("item", "value")

    assert_equal "value", cache.decrypt("item")
    retire(ring)
    cache.on_fetch = ->(*) { raise IOError, "store unavailable" }

    assert_raises(IOError) { cache.decrypt("item") }
    cache.on_fetch = nil

    assert_equal "value", cache.decrypt("item")
  end

  def test_eviction_drops_only_entries_under_retired_keys
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.set("old", "first")
    cache.set("new", "second")

    assert_equal "first", cache.decrypt("old")
    old = ring.current_version
    ring.rotate

    assert_equal "second", cache.decrypt("new")
    ring.retire(old)

    assert_equal "first", cache.decrypt("old")
    assert_equal "second", cache.decrypt("new")
    assert_equal %w[old new old], cache.fetches
  end

  def test_in_a_collection_a_value_under_a_retired_key_no_longer_fails_the_lookup
    ring = HkdfGuardTest::FakeKeyRing.new
    cache = remote(ring: ring)
    cache.set("item", "value")
    collection = C::ProtectedCacheCollection.new.add(cache)

    assert_equal "value", collection.decrypt("item")
    retire(ring)

    assert_equal "value", collection.decrypt("item")
  end
end
