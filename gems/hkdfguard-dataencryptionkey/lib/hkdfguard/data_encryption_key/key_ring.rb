# frozen_string_literal: true

require "weakref"

module HkdfGuard
  module DataEncryptionKey
    # Data encryption keys by version, for heavily concurrent use. #get reads a frozen map that #add
    # replaces, so the hot path never takes a lock; #add is serialized, as registration happens only
    # at startup and rotation.
    #
    # The highest registered version is current, the moment it is added: there is no separate call
    # to designate one. The ring owns every key added to it, and #close closes each.
    #
    # A ring built with ephemeral keys rotates on a schedule (KeyRingBuilder#with_ephemeral_key_rotation):
    # every interval it makes a fresh ephemeral key and adds it at current_version + 1. A superseded
    # ephemeral key stays registered for ephemeral_key_retention, so what it encrypted still decrypts
    # for that long; then a rotation closes it (wiping its DEK) and removes it. Key files are never
    # retired.
    #
    # It also rotates early: when an encrypt under its current ephemeral key is refused with
    # EncryptionLimitReachedError, the ring starts one rotation in the background, exactly as the
    # timer would. The failing call still raises; reports are merged, and early rotations start at
    # most once a minute. This happens with scheduled rotation off too. Key files never rotate early.
    # A new key has the algorithm of the version it replaces.
    class KeyRing
      include Abstractions::KeyRing

      SCHEDULE_TRIGGER = "schedule"
      LIMIT_TRIGGER = "limit"
      INT32 = (-(2**31))..((2**31) - 1)
      MONOTONIC_CLOCK = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      CLOSED = "The key ring has been closed."

      Telemetry = Diagnostics::Telemetry::DATA_PROTECTION
      Names = Diagnostics::ActivityNames::DataProtection
      Attributes = Diagnostics::AttributeNames
      Log = Diagnostics::Log
      private_constant :Telemetry, :Names, :Attributes, :Log

      # How often the ring adds a fresh ephemeral key, in seconds; nil when it doesn't rotate.
      attr_reader :ephemeral_key_rotation_interval

      # How long a superseded ephemeral key stays registered, in seconds; nil on a ring without
      # ephemeral keys.
      attr_reader :ephemeral_key_retention

      # format_provider formats and parses the values of the ring's protectors.
      def initialize(format_provider = DefaultFormatProvider.new)
        @format_provider = format_provider
        @keys = {}.freeze
        @current_version = nil
        @add_lock = Mutex.new
        @closing = false
        @closed = false
        @close_lock = Mutex.new
        @callbacks = []
        @callback_lock = Mutex.new
        @pid = Process.pid
        init_rotation
      end

      # The highest version registered so far: what new values are encrypted under. Raises
      # InvalidOperationError when no key has been added.
      def current_version
        version = @current_version
        raise InvalidOperationError, "No current version has been set. Add a key first." if version.nil?

        version
      end

      # Registers key at version (a 32-bit Integer); above every version so far, it becomes current.
      # On success the ring owns key; when add raises, the caller still does. Raises ArgumentError
      # when version is taken, ObjectDisposedError once closed.
      def add(version, key)
        unless version.is_a?(Integer) && INT32.cover?(version)
          raise ArgumentError,
                "The version must be a 32-bit Integer."
        end
        raise ArgumentError, "key is required." if key.nil?

        superseded = Quiet.span(Telemetry, Names::KEY_RING_ADD) do |span|
          register(span, version, key)
        rescue StandardError => e
          Quiet.record(span, e)
          raise
        end
        # Outside the lock, so a callback can use the ring.
        notify_rotated(version) if superseded
        nil
      end

      # Calls callable (or the block) with the new current version each time an added version
      # supersedes the current one. Held weakly, as .NET holds it: keep a reference to it for as long
      # as it should be called. Run quietly: whatever it raises is ignored.
      def add_rotation_callback(callable = nil, &block)
        callback = callable || block
        raise ArgumentError, "A rotation callback is required." unless callback.respond_to?(:call)

        @callback_lock.synchronize { @callbacks << WeakRef.new(callback) }
        nil
      end

      # The key for version. Raises KeyNotFoundError when there is none: never added, or a superseded
      # ephemeral key that has been retired.
      def get(version)
        key = @keys[version]
        return key if key

        error = KeyNotFoundError.new("No key is registered for version #{version}.")
        Telemetry.in_span(Names::KEY_RING_GET) { raise error }
      end

      # The key for version, or nil: for the hot path, where a miss is routine.
      def try_get(version) = @keys[version]

      # [current version, its key], read together. Raises InvalidOperationError in a process forked
      # from the one that built the ring: its rotation thread didn't survive the fork, and each
      # process would count its keys' encryptions separately. Build the ring after forking; get and
      # decryption still work.
      def current
        check_process
        version = @current_version
        Telemetry.in_span(Names::KEY_RING_GET_CURRENT) { current_version } if version.nil?
        [version, get(version)]
      end

      # A DataProtector bound to this ring, with name's UTF-8 bytes as the AAD of every value.
      # ProtectedConfigurationPurpose.for(key) names the protector encrypted configuration reads that
      # key with, which is how pipeline-protected values decrypt. Raises ArgumentError for an empty
      # name, one that isn't valid UTF-8, or one starting with ProtectedCacheBase::AAD_PREFIX - those
      # AADs are the caches' alone.
      def create_protector(name)
        raise ArgumentError, "A protector name is required." if name.nil? || name.empty?

        utf8 = Abstractions::Text.strict_utf8(name, "protector name")
        prefix = Abstractions::ProtectedCacheBase::AAD_PREFIX
        if utf8.start_with?(prefix)
          raise ArgumentError, "Protector names starting with '#{prefix}' are reserved for ProtectedCache's entries."
        end

        DataProtector.send(:new, utf8, self, @format_provider)
      end

      # Whether value is marked as a stored value in this ring's format, whether or not it parses or
      # decrypts: what tells a damaged protected value from a plain one.
      def format_marker?(value) = @format_provider.format_marker?(value)

      # The registered versions, lowest first.
      def versions = @keys.keys.sort

      # Stops rotation, waiting for one in flight, then closes every key - each of them, whatever an
      # earlier one raises, re-raising afterwards. Keys stay registered, so a later operation fails
      # with the key's own ObjectDisposedError. Safe to call more than once.
      def close
        return nil if @close_lock.synchronize { @closing.tap { @closing = true } }

        stop_ephemeral_key_rotation
        keys = @add_lock.synchronize do
          @closed = true
          @keys
        end
        raise_failures(close_all(keys.values))
        nil
      end

      def closed? = @closed

      def inspect
        "#<#{self.class.name} current #{@current_version.inspect}, #{@keys.size} keys#{' closed' if closed?}>"
      end

      private

      def check_process
        return if Process.pid == @pid

        raise InvalidOperationError,
              "This key ring was built in process #{@pid}, and this is #{Process.pid}, a fork of it: its " \
              "ephemeral key rotation stopped at the fork, and each process would count its keys' encryptions " \
              "separately. Build the ring after forking (in each worker); decryption still works."
      end

      def register(span, version, key)
        @add_lock.synchronize do
          raise ObjectDisposedError, CLOSED if @closed
          raise ArgumentError, "A key for version #{version} is already registered." if @keys.key?(version)

          @keys = @keys.merge(version => key).freeze
          current = @current_version
          became_current = current.nil? || version > current
          @current_version = version if became_current
          Quiet.run do
            Telemetry.log_sensitive_operation(span, Names::KEY_RING_ADD,
                                              Attributes::KEY_VERSION => version,
                                              Attributes::KEY_RING_BECAME_CURRENT => became_current)
          end
          became_current && !current.nil?
        end
      end

      # Runs every live rotation callback, quietly, dropping those that have been collected.
      def notify_rotated(version)
        live = []
        @callback_lock.synchronize do
          @callbacks.select! do |reference|
            target = live_target(reference)
            live << target if target
            target
          end
        end
        live.each { |callback| Quiet.run { callback.call(version) } }
      end

      def live_target(reference)
        reference.__getobj__
      rescue WeakRef::RefError
        nil
      end

      def close_all(keys)
        keys.each_with_object([]) do |key, failures|
          key.close if key.respond_to?(:close)
        rescue StandardError => e
          failures << e
        end
      end

      def raise_failures(failures)
        raise failures.first if failures.size == 1
        return if failures.empty?

        raise AggregateError.new("More than one key failed to dispose; every key was still disposed.", failures)
      end

      # Rotation. Configured by KeyRingBuilder#build; tests drive it through send.

      def init_rotation
        @create_ephemeral_key = nil
        @rotation_logger = nil
        @rotation_lock = Mutex.new
        @early_lock = Mutex.new
        @rotation_stopped = false
        @early_thread = nil
        @last_early_start = nil
        @early_rotation_minimum_gap = 60
        @timer_thread = nil
        @timer_lock = Mutex.new
        @timer_signal = ConditionVariable.new
        @timer_stopped = false
        @clock = MONOTONIC_CLOCK
        # The versions eligible for retirement, and when a rotation first saw each superseded (by
        # the monotonic clock, so a wall-clock jump can neither retire a key early nor keep it
        # forever). Only the rotation under @rotation_lock touches them.
        @ephemeral_versions = Set.new
        @superseded_at = {}
      end

      # Enables retirement: versions are eligible (as is every version a rotation adds), and a
      # superseded one is kept for retention seconds.
      def configure_ephemeral_key_retention(retention, versions)
        @ephemeral_key_retention = retention
        @ephemeral_versions.merge(versions)
      end

      # Enables rotation, scheduled or early: create_key.call(algorithm) makes each new key, given
      # the algorithm of the version it replaces.
      def configure_ephemeral_key_creation(create_key, logger)
        @create_ephemeral_key = create_key
        @rotation_logger = logger
      end

      # Marks key, at version, as ephemeral: an encrypt refused under it while it is current rotates
      # the ring early. A key that can't report is left alone.
      def track_ephemeral_key(version, key)
        return unless key.respond_to?(:encryption_limit_reached=)

        key.encryption_limit_reached = ->(error) { report_encryption_limit_reached(version, error) }
      end

      # Starts the scheduled rotation: every interval seconds, a rotation.
      def start_ephemeral_key_rotation(interval)
        if @create_ephemeral_key.nil?
          raise InvalidOperationError, "Ephemeral key creation must be configured before rotation starts."
        end

        @ephemeral_key_rotation_interval = interval
        @timer_thread = background { run_rotation_timer(interval) }
      end

      def run_rotation_timer(interval)
        next_tick = MONOTONIC_CLOCK.call + interval
        until wait_for_tick(next_tick)
          rotate_core(SCHEDULE_TRIGGER, nil)
          # Like a periodic timer: ticks missed while rotating are merged into one, run at once.
          next_tick = [next_tick + interval, MONOTONIC_CLOCK.call].max
        end
      end

      # Waits until next_tick; true when rotation was stopped first.
      def wait_for_tick(next_tick)
        @timer_lock.synchronize do
          until @timer_stopped
            remaining = next_tick - MONOTONIC_CLOCK.call
            return false unless remaining.positive?

            @timer_signal.wait(@timer_lock, remaining)
          end
          true
        end
      end

      # The current ephemeral key at version refused an encrypt. Starts one early rotation in the
      # background, unless one is running, one started less than the minimum gap ago, version is no
      # longer current, or the ring is closing. Never blocks and never raises.
      def report_encryption_limit_reached(version, error)
        return if @create_ephemeral_key.nil? || @current_version != version

        @early_lock.synchronize do
          return if @rotation_stopped || @early_thread&.alive?

          now = @clock.call
          return if @last_early_start && now - @last_early_start < @early_rotation_minimum_gap

          @last_early_start = now
          @early_thread = background { rotate_core(LIMIT_TRIGGER, [version, error]) }
        end
      end

      # One scheduled rotation, for tests.
      def rotate_ephemeral_key = rotate_core(SCHEDULE_TRIGGER, nil)

      # One rotation: a fresh key, with the algorithm of the current version, added at
      # current_version + 1, then every ephemeral key whose retention has run out retired. A failure
      # is recorded and logged, the current key stays in use, and the next tick or report tries
      # again. An early rotation (early = [version, error]) does nothing once its version is no
      # longer current. True when a new key became current.
      def rotate_core(trigger, early)
        @rotation_lock.synchronize do
          return false if early && early.first != @current_version

          Quiet.span(Telemetry, Names::KEY_RING_ROTATE_EPHEMERAL) { |span| rotate_under_lock(span, trigger, early) }
        end
      end

      def rotate_under_lock(span, trigger, early)
        logger = @rotation_logger
        Quiet.run { span&.set_attribute(Attributes::TRIGGER, trigger) }
        current = current_version
        Quiet.run { Log.ephemeral_key_rotation_started(logger, current, early.last.message) } if early
        return rotation_failed(span, logger, current, exhausted_error) if current == INT32.max

        key = add_new_key(current)
        return rotation_failed(span, logger, current, key) if key.is_a?(Exception)

        @ephemeral_versions << (current + 1)
        track_ephemeral_key(current + 1, key)
        Quiet.run { span&.set_attribute(Attributes::KEY_VERSION, current + 1) }
        Quiet.run { Log.ephemeral_key_rotated(logger, current + 1) }
        retire_superseded_ephemeral_keys(@clock.call, logger)
        true
      end

      # The key added at current + 1, or the error that stopped it - the key closed, as the ring
      # never owned it.
      def add_new_key(current)
        algorithm = try_get(current)&.algorithm || Abstractions::AeadAlgorithm::AES_256_GCM
        key = nil
        begin
          key = @create_ephemeral_key.call(algorithm)
          add(current + 1, key)
          key
        rescue StandardError => e
          close_unowned(key, e)
        end
      end

      def close_unowned(key, error)
        key&.close
        error
      rescue StandardError => e
        AggregateError.new("One or more errors occurred.", [error, e])
      end

      def exhausted_error
        InvalidOperationError.new(
          "Version #{INT32.max} is current, so there is no higher version to rotate to; the current key stays in use."
        )
      end

      def rotation_failed(span, logger, current, error)
        Quiet.record(span, error)
        Quiet.run { Log.ephemeral_key_rotation_failed(logger, current, error) }
        false
      end

      # Retires every ephemeral key superseded at least ephemeral_key_retention seconds ago: removes
      # it, so get no longer finds it, and closes it, wiping its DEK. A key is first seen superseded
      # by the rotation after the one replacing it, so it is kept at least the retention. now is a
      # monotonic time in seconds, a parameter so tests can move time.
      def retire_superseded_ephemeral_keys(now, logger)
        return if @ephemeral_key_retention.nil?

        current = @current_version
        @ephemeral_versions.each { |version| @superseded_at[version] ||= now unless version == current }
        @superseded_at.to_a.each do |version, superseded_at|
          next if version == current || now - superseded_at < @ephemeral_key_retention

          @superseded_at.delete(version)
          @ephemeral_versions.delete(version)
          retire(version, logger)
        end
      end

      def retire(version, logger)
        key = @add_lock.synchronize do
          @keys[version].tap { |found| @keys = @keys.except(version).freeze if found }
        end
        return if key.nil?

        begin
          key.close if key.respond_to?(:close)
        rescue StandardError => e
          # Already out of the ring; a failure to close it must not stop the rotation.
          return Quiet.run { Log.ephemeral_key_retirement_failed(logger, version, e) }
        end
        Quiet.run { Log.ephemeral_key_retired(logger, version) }
      end

      # Stops the timer and any early rotation, and waits for one in flight, before any key is closed.
      def stop_ephemeral_key_rotation
        early = @early_lock.synchronize do
          @rotation_stopped = true
          @early_thread
        end
        @timer_lock.synchronize do
          @timer_stopped = true
          @timer_signal.broadcast
        end
        [@timer_thread, early].each { |thread| thread.join if thread && thread != Thread.current }
      end

      def background(&)
        Thread.new(&).tap { |thread| thread.report_on_exception = false }
      end
    end
  end
end
