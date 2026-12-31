# frozen_string_literal: true

require_relative "test_helper"

class KeyRingTest < Minitest::Test
  include DekTest

  def setup
    @ring = D::KeyRing.new
  end

  def teardown
    @ring.close
  end

  def test_an_empty_ring_has_no_current_version
    error = assert_raises(HkdfGuard::InvalidOperationError) { @ring.current_version }

    assert_equal "No current version has been set. Add a key first.", error.message
    assert_raises(HkdfGuard::InvalidOperationError) { @ring.current }
    assert_empty @ring.versions
  end

  def test_the_highest_version_is_current
    one = HkdfGuardTest::FakeKey.new
    three = HkdfGuardTest::FakeKey.new
    @ring.add(3, three)
    @ring.add(1, one)

    assert_equal 3, @ring.current_version
    assert_equal [3, three], @ring.current
    assert_same one, @ring.get(1)
    assert_same one, @ring.try_get(1)
    assert_nil @ring.try_get(2)
    assert_equal [1, 3], @ring.versions
    assert_equal "#<HkdfGuard::DataEncryptionKey::KeyRing current 3, 2 keys>", @ring.inspect
  end

  def test_every_int32_is_a_version
    @ring.add(-(2**31), HkdfGuardTest::FakeKey.new)

    assert_equal(-(2**31), @ring.current_version)
    @ring.add((2**31) - 1, HkdfGuardTest::FakeKey.new)

    assert_equal (2**31) - 1, @ring.current_version
  end

  def test_add_refuses_bad_input
    @ring.add(1, HkdfGuardTest::FakeKey.new)

    assert_equal "A key for version 1 is already registered.",
                 assert_raises(ArgumentError) { @ring.add(1, HkdfGuardTest::FakeKey.new) }.message
    assert_raises(ArgumentError) { @ring.add(2**31, HkdfGuardTest::FakeKey.new) }
    assert_raises(ArgumentError) { @ring.add("2", HkdfGuardTest::FakeKey.new) }
    assert_raises(ArgumentError) { @ring.add(2, nil) }
  end

  def test_get_misses_raise_and_are_traced
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      error = assert_raises(HkdfGuard::KeyNotFoundError) { @ring.get(5) }

      assert_equal "No key is registered for version 5.", error.message
      assert_equal 1, provider.named("hkdfguard.data_protection.key_ring.get").first.exceptions.size
      assert_raises(HkdfGuard::InvalidOperationError) { @ring.current }
      assert_equal 1, provider.named("hkdfguard.data_protection.key_ring.get_current").size
    end
  end

  def test_add_is_traced_quietly
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION) do
        @ring.add(1, HkdfGuardTest::FakeKey.new)
        assert_raises(ArgumentError) { @ring.add(1, HkdfGuardTest::FakeKey.new) }
      end
      adds = provider.named("hkdfguard.data_protection.key_ring.add")

      assert adds.first.events.first.last["hkdfguard.key_ring.became_current"]
      assert_equal(["ArgumentError"], adds.last.exceptions.map { |e| e.class.name })
      provider.raise_on_start = RuntimeError.new("tracer down")
      @ring.add(2, HkdfGuardTest::FakeKey.new)

      assert_equal 2, @ring.current_version
    end
  end

  def test_rotation_callbacks_run_on_supersession_only_and_quietly
    seen = []
    callback = ->(version) { seen << version }
    failing = ->(_version) { raise "callback failed" }
    @ring.add_rotation_callback(callback)
    @ring.add_rotation_callback(failing)
    block_seen = []
    @ring.add_rotation_callback { |version| block_seen << version }
    @ring.add(1, HkdfGuardTest::FakeKey.new)
    @ring.add(3, HkdfGuardTest::FakeKey.new)
    @ring.add(2, HkdfGuardTest::FakeKey.new)

    assert_equal [3], seen
    assert_raises(ArgumentError) { @ring.add_rotation_callback }
    assert_raises(ArgumentError) { @ring.add_rotation_callback(Object.new) }
  end

  def test_collected_callbacks_are_dropped
    dead = Object.new
    def dead.__getobj__ = raise(WeakRef::RefError)
    @ring.instance_variable_get(:@callbacks) << dead
    @ring.add(1, HkdfGuardTest::FakeKey.new)
    @ring.add(2, HkdfGuardTest::FakeKey.new)

    assert_empty @ring.instance_variable_get(:@callbacks)
  end

  def test_create_protector_rules
    assert_equal "A protector name is required.", assert_raises(ArgumentError) { @ring.create_protector("") }.message
    assert_raises(ArgumentError) { @ring.create_protector(nil) }
    assert_raises(ArgumentError) { @ring.create_protector("\xFF".b) }
    error = assert_raises(ArgumentError) { @ring.create_protector("HkdfGuard.Cache:x") }

    assert_equal "Protector names starting with 'HkdfGuard.Cache:' are reserved for ProtectedCache's entries.",
                 error.message
    assert_instance_of D::DataProtector, @ring.create_protector("hkdfguard.cache:x")
  end

  def test_format_marker_follows_the_format_provider
    assert @ring.format_marker?(" enc::v1::")
    refute @ring.format_marker?("plain")
  end

  def test_close_closes_every_key_and_keeps_them_registered
    one = HkdfGuardTest::FakeKey.new
    @ring.add(1, one)
    @ring.close
    @ring.close

    assert one.closed
    assert_predicate @ring, :closed?
    assert_same one, @ring.get(1)
    assert_equal D::KeyRing::CLOSED.to_s, assert_raises(HkdfGuard::ObjectDisposedError) { @ring.add(2, one) }.message
    assert_includes @ring.inspect, "closed"
  end

  def test_close_raises_a_single_failure_after_closing_the_rest
    good = HkdfGuardTest::FakeKey.new
    @ring.add(1, DekTest::FailingCloseKey.new)
    @ring.add(2, good)
    @ring.add(3, Object.new)

    assert_raises(HkdfGuard::CryptographicError) { @ring.close }
    assert good.closed
  end

  def test_close_aggregates_several_failures
    @ring.add(1, DekTest::FailingCloseKey.new)
    @ring.add(2, DekTest::FailingCloseKey.new)
    error = assert_raises(HkdfGuard::AggregateError) { @ring.close }

    assert_equal 2, error.errors.size
    assert_equal "More than one key failed to dispose; every key was still disposed.", error.message
  end

  def test_a_forked_child_cant_encrypt_but_can_decrypt
    @ring.add(1, DekTest.key)
    protector = @ring.create_protector("orders")
    encrypted = protector.encrypt(+"before")
    error = Process.stub(:pid, Process.pid + 1) do
      assert_equal "before", protector.decrypt(encrypted)
      assert_raises(HkdfGuard::InvalidOperationError) { protector.encrypt(+"after") }
    end

    assert_equal "This key ring was built in process #{Process.pid}, and this is #{Process.pid + 1}, a fork of it: " \
                 "its ephemeral key rotation stopped at the fork, and each process would count its keys' encryptions " \
                 "separately. Build the ring after forking (in each worker); decryption still works.", error.message
    assert_match(/\Aenc::v1::/, protector.encrypt(+"after"))
  end

  def test_in_a_real_fork_encryption_is_refused
    skip "no fork here" unless Process.respond_to?(:fork)

    in_a_fork_child
  end

  def in_a_fork_child
    @ring.add(1, DekTest.key)
    protector = @ring.create_protector("orders")
    encrypted = protector.encrypt(+"before")
    reader, writer = IO.pipe
    pid = fork do
      reader.close
      results = [protector.decrypt(encrypted)]
      begin
        protector.encrypt(+"after")
        results << "encrypted"
      rescue HkdfGuard::InvalidOperationError => e
        results << e.class.name
      end
      writer.write(results.join("|"))
      writer.close
      exit!(0)
    end
    writer.close
    Process.wait(pid)

    assert_equal "before|HkdfGuard::InvalidOperationError", reader.read
  ensure
    reader&.close
  end
end
