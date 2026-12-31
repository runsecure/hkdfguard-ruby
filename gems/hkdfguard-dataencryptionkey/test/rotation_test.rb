# frozen_string_literal: true

require_relative "test_helper"

class RotationTest < Minitest::Test
  include DekTest

  # A ring with ephemeral key creation configured, a fake clock, and a recording logger.
  def ring(versions: [1], retention: 60, creator: nil, algorithm: AES)
    @logger = HkdfGuardTest::RecordingLogger.new
    @now = 1000.0
    ring = D::KeyRing.new
    created = []
    creator ||= lambda do |alg|
      DekTest.key(alg).tap { |key| created << key }
    end
    @created = created
    ring.send(:configure_ephemeral_key_creation, creator, @logger)
    versions.each do |version|
      key = DekTest.key(algorithm)
      ring.add(version, key)
      ring.send(:track_ephemeral_key, version, key)
    end
    ring.send(:configure_ephemeral_key_retention, retention, versions)
    ring.instance_variable_set(:@clock, -> { @now })
    @ring = ring
  end

  def teardown
    @ring&.close
  end

  def test_a_rotation_adds_the_next_version_with_the_same_algorithm
    ring(algorithm: CHACHA)

    assert ring_rotate
    assert_equal 2, @ring.current_version
    assert_equal CHACHA, @ring.get(2).algorithm
    assert_equal [6], @logger.event_ids
  end

  def test_superseded_keys_are_retired_after_the_retention
    ring
    old = @ring.get(1)
    ring_rotate
    @now += 59
    ring_rotate

    assert @ring.try_get(1)
    @now += 61
    ring_rotate

    assert_nil @ring.try_get(1)
    assert_predicate old, :closed?
    assert_includes @logger.event_ids, 8
    assert_equal([1, 2, 3, 4].drop(2), @ring.versions.select { |v| v >= 3 })
  end

  def test_a_retirement_that_fails_to_close_is_logged
    ring(versions: [])
    @ring.add(1, DekTest::FailingCloseKey.new)
    @ring.send(:configure_ephemeral_key_retention, 60, [1])
    ring_rotate
    @now += 120
    ring_rotate

    assert_nil @ring.try_get(1)
    assert_includes @logger.event_ids, 9
  end

  def test_a_retired_version_already_gone_is_skipped
    ring
    ring_rotate
    @ring.send(:retire, 1, nil)
    @now += 120
    ring_rotate

    assert_nil @ring.try_get(1)
  end

  def test_without_retention_nothing_is_retired
    ring
    @ring.instance_variable_set(:@ephemeral_key_retention, nil)
    ring_rotate
    @now += 10_000
    ring_rotate

    assert @ring.try_get(1)
  end

  def test_a_failing_creator_keeps_the_current_key
    ring(creator: ->(_algorithm) { raise HkdfGuard::CryptographicError, "KEK unavailable" })

    refute ring_rotate
    assert_equal 1, @ring.current_version
    assert_equal [7], @logger.event_ids
  end

  def test_a_key_that_cannot_be_added_is_closed
    key = HkdfGuardTest::FakeKey.new
    ring(creator: ->(_algorithm) { key })
    @ring.add(2, HkdfGuardTest::FakeKey.new)

    refute ring_rotate_from(1)
    assert key.closed
  end

  def test_a_close_failure_is_reported_with_the_rotation_failure
    ring(creator: ->(_algorithm) { DekTest::FailingCloseKey.new })
    @ring.add(2, HkdfGuardTest::FakeKey.new)
    @ring.instance_variable_set(:@current_version, 1)

    refute ring_rotate
    assert_instance_of HkdfGuard::AggregateError, @logger.entries.last.message.exception
  end

  def test_versions_run_out_at_int32_max
    ring(versions: [(2**31) - 1])

    refute ring_rotate
    assert_match(/no higher version/, @logger.entries.last.message.exception.message)
  end

  def test_rotation_is_traced_with_its_trigger_quietly
    ring
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      ring_rotate
      span = provider.named("hkdfguard.data_protection.key_ring.rotate_ephemeral").first

      assert_equal "schedule", span.attributes["hkdfguard.trigger"]
      assert_equal 2, span.attributes["hkdfguard.key_version"]
      provider.raise_on_start = RuntimeError.new("tracer down")

      assert ring_rotate
    end
  end

  def test_the_encryption_limit_rotates_early_once
    ring(versions: [])
    key = DekTest.key(budget: M::EncryptionBudget.new(warning_threshold: 1, limit: 1))
    @ring.add(1, key)
    @ring.send(:track_ephemeral_key, 1, key)
    key.encrypt(+"x")

    assert_raises(HkdfGuard::EncryptionLimitReachedError) { key.encrypt(+"y") }
    early_thread&.join

    assert_equal 2, @ring.current_version
    assert_equal [14, 6], @logger.event_ids
    # Version 1 is no longer current: a further refusal starts nothing.
    assert_raises(HkdfGuard::EncryptionLimitReachedError) { key.encrypt(+"z") }
    assert_equal 2, @ring.current_version
  end

  def test_early_rotations_are_spaced_by_the_minimum_gap
    ring
    error = HkdfGuard::EncryptionLimitReachedError.new("limit")
    @ring.send(:report_encryption_limit_reached, 1, error)
    early_thread.join
    @ring.instance_variable_set(:@last_early_start, @now)
    @ring.send(:report_encryption_limit_reached, 2, error)

    assert_equal 2, @ring.current_version
    @now += 61
    @ring.send(:report_encryption_limit_reached, 2, error)
    early_thread.join

    assert_equal 3, @ring.current_version
  end

  def test_an_early_rotation_that_lost_its_race_does_nothing
    ring
    ring_rotate

    refute @ring.send(:rotate_core, D::KeyRing::LIMIT_TRIGGER, [1, HkdfGuard::EncryptionLimitReachedError.new("x")])
  end

  def test_reports_are_ignored_without_creation_or_once_stopped
    plain = D::KeyRing.new
    plain.add(1, HkdfGuardTest::FakeKey.new)
    plain.send(:report_encryption_limit_reached, 1, nil)

    assert_nil plain.instance_variable_get(:@early_thread)
    plain.close
    ring
    @ring.send(:stop_ephemeral_key_rotation)
    @ring.send(:report_encryption_limit_reached, 1, nil)

    assert_nil early_thread
  end

  def test_a_running_early_rotation_merges_reports
    gate = Queue.new
    ring(creator: lambda do |alg|
      gate.pop
      DekTest.key(alg)
    end)
    error = HkdfGuard::EncryptionLimitReachedError.new("limit")
    @ring.send(:report_encryption_limit_reached, 1, error)
    first = early_thread
    @now += 1000
    @ring.send(:report_encryption_limit_reached, 1, error)

    assert_same first, early_thread
    gate << :go
    first.join

    assert_equal 2, @ring.current_version
  end

  def test_a_missing_current_key_rotates_to_aes
    ring(algorithm: CHACHA)
    @ring.instance_variable_set(:@keys, {}.freeze)

    assert ring_rotate
    assert_equal AES, @ring.get(2).algorithm
  end

  def test_a_retired_key_without_close_is_just_removed
    ring(versions: [])
    @ring.add(1, Object.new)
    @ring.send(:retire, 1, @logger)

    assert_nil @ring.try_get(1)
    assert_equal [8], @logger.event_ids
  end

  def test_keys_that_cannot_report_are_not_tracked
    ring
    @ring.send(:track_ephemeral_key, 5, Object.new)
  end

  def test_the_timer_rotates_on_its_interval_until_closed
    ring
    @ring.send(:start_ephemeral_key_rotation, 0.02)

    assert_in_delta 0.02, @ring.ephemeral_key_rotation_interval
    assert(DekTest.eventually { @ring.current_version >= 3 })
    @ring.close
    version = @ring.current_version
    sleep 0.05

    assert_equal version, @ring.current_version
  end

  def test_the_timer_catches_up_after_a_slow_rotation
    gate = Queue.new
    ring(creator: lambda do |alg|
      gate.pop
      DekTest.key(alg)
    end)
    @ring.send(:start_ephemeral_key_rotation, 0.01)
    sleep 0.05
    2.times { gate << :go }

    assert(DekTest.eventually { @ring.current_version >= 3 })
    gate << :go
    3.times { gate << :go }
  end

  def test_a_callback_closing_the_ring_from_the_rotation_thread_does_not_deadlock
    ring
    closer = ->(_version) { @ring.close }
    @ring.add_rotation_callback(closer)
    @ring.send(:start_ephemeral_key_rotation, 0.01)

    assert(DekTest.eventually { @ring.closed? })
  end

  def test_rotation_needs_creation_configured
    plain = D::KeyRing.new
    error = assert_raises(HkdfGuard::InvalidOperationError) { plain.send(:start_ephemeral_key_rotation, 1) }

    assert_equal "Ephemeral key creation must be configured before rotation starts.", error.message
  end

  private

  def ring_rotate = @ring.send(:rotate_ephemeral_key)

  def ring_rotate_from(version)
    @ring.instance_variable_set(:@current_version, version)
    ring_rotate
  end

  def early_thread = @ring.instance_variable_get(:@early_thread)
end
