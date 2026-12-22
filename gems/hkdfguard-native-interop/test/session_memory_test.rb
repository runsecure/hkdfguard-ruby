# frozen_string_literal: true

require_relative "test_helper"

# SessionMemory: the sizing and the working-set calls against a fake system everywhere, and on
# Windows against this very process.
class SessionMemoryTest < Minitest::Test
  include InteropTest

  M = I::SessionMemory
  KIB = 1024
  SOFT = 0x2 | 0x8 # QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE

  # Windows::System's working-set calls over a scripted working set, refusing, as Windows does, a
  # minimum above the maximum.
  class FakeSystem
    attr_reader :minimum, :maximum, :flags, :sets

    def initialize(minimum: 200 * KIB, maximum: 1380 * KIB, flags: 0, get_fails: false, set_fails_on: nil)
      @minimum = minimum
      @maximum = maximum
      @flags = flags
      @get_fails = get_fails
      @set_fails_on = set_fails_on
      @sets = []
    end

    def working_set = @get_fails ? nil : [@minimum, @maximum, @flags]

    def set_working_set(minimum, maximum, flags)
      @sets << [minimum, maximum, flags]
      return false if @sets.size == @set_fails_on || minimum > maximum

      @minimum = minimum
      @maximum = maximum
      @flags = flags
      true
    end

    # ERROR_WORKING_SET_QUOTA
    def last_error = 1453
  end

  def reserve(sessions, system) = M.reserve(sessions, system: system, platform: :windows)

  def test_a_session_locks_28_kib_and_the_process_4_kib_once
    assert_equal 32 * KIB, M.bytes_for(1)
    assert_equal (4 * KIB) + (8 * 28 * KIB), M.bytes_for(8) # 228 KiB: the admin guide's default
    assert_equal 1796 * KIB, M.bytes_for(64) # the admin guide's ceiling for SessionMaxSessions
    assert_equal M::PROCESS_BYTES + (M::SESSION_BYTES * 320), M.bytes_for(M::MAX_SESSIONS)
  end

  def test_a_session_count_outside_the_policy_ceilings_or_not_an_integer_is_refused
    [0, -1, 64 + 256 + 1, true, 8.0, "8", nil].each do |bad|
      system = FakeSystem.new
      error = assert_raises(ArgumentError) { reserve(bad, system) }

      assert_equal "sessions must be an Integer from 1 to 320, not #{bad.inspect}.", error.message
      assert_empty system.sets
    end
  end

  def test_the_maximum_is_raised_first_then_the_minimum_both_soft
    system = FakeSystem.new(minimum: 200 * KIB, maximum: 210 * KIB) # a maximum the raised minimum would pass

    assert_nil reserve(8, system)
    more = M.bytes_for(8)

    assert_equal [[200 * KIB, (210 * KIB) + more, SOFT], [(200 * KIB) + more, (210 * KIB) + more, SOFT]], system.sets
    assert_equal [(200 * KIB) + more, (210 * KIB) + more, SOFT], [system.minimum, system.maximum, system.flags]
  end

  def test_each_call_adds_to_what_earlier_calls_reserved
    system = FakeSystem.new
    reserve(8, system)
    reserve(2, system)

    assert_equal (200 * KIB) + M.bytes_for(8) + M.bytes_for(2), system.minimum
  end

  def test_elsewhere_nothing_is_called
    %i[linux mac_os other].each do |platform|
      system = FakeSystem.new(get_fails: true)

      assert_nil M.reserve(8, system: system, platform: platform)
      assert_empty system.sets
    end
  end

  def test_elsewhere_the_count_is_still_checked
    assert_raises(ArgumentError) { M.reserve(0, system: FakeSystem.new, platform: :linux) }
  end

  def test_a_working_set_that_cant_be_read_raises_and_changes_nothing
    system = FakeSystem.new(get_fails: true)
    error = assert_raises(HkdfGuard::InvalidOperationError) { reserve(8, system) }

    assert_equal "GetProcessWorkingSetSizeEx could not raise the working set for the native library's locked " \
                 "session memory (Windows error 1453).", error.message
    assert_empty system.sets
  end

  def test_a_refused_maximum_changes_nothing
    system = FakeSystem.new(set_fails_on: 1)
    error = assert_raises(HkdfGuard::InvalidOperationError) { reserve(8, system) }

    assert_match(/\ASetProcessWorkingSetSizeEx could not raise the working set .* \(Windows error 1453\)\.\z/,
                 error.message)
    assert_equal [200 * KIB, 1380 * KIB], [system.minimum, system.maximum]
    assert_equal 1, system.sets.size
  end

  def test_a_refused_minimum_puts_the_maximum_and_its_flags_back
    system = FakeSystem.new(flags: 0x1, set_fails_on: 2)
    error = assert_raises(HkdfGuard::InvalidOperationError) { reserve(8, system) }

    assert_match(/\ASetProcessWorkingSetSizeEx could not raise/, error.message)
    assert_equal [200 * KIB, 1380 * KIB, 0x1], [system.minimum, system.maximum, system.flags]
    assert_equal [200 * KIB, 1380 * KIB, 0x1], system.sets.last
  end

  def test_on_windows_this_processs_working_set_is_raised
    skip "Windows only." unless I::Platform.current == :windows

    system = I::Windows::System.new
    before = system.working_set

    refute_nil before
    assert_nil M.reserve(1)
    after = system.working_set
    more = M.bytes_for(1)

    assert_equal [before[0] + more, before[1] + more], after.first(2)
    assert_equal SOFT, after[2] & SOFT
  end
end
