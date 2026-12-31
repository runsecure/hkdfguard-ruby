# frozen_string_literal: true

require_relative "test_helper"

class KeyRingBuilderTest < Minitest::Test
  include DekTest

  def test_defaults
    builder = D::KeyRingBuilder.new

    assert_equal AES, builder.algorithm
    assert_equal HkdfGuard::Abstractions::EphemeralKeyStorage::MANAGED, builder.ephemeral_key_storage
    assert_equal 86_400, builder.ephemeral_key_rotation_interval
    assert_equal 86_400, builder.ephemeral_key_retention
    assert_nil builder.service_name
  end

  def test_setting_validation
    builder = D::KeyRingBuilder.new

    assert_raises(ArgumentError) { builder.with_algorithm(3) }
    assert_raises(ArgumentError) { builder.with_ephemeral_key_storage(2) }
    error = assert_raises(ArgumentError) { builder.with_ephemeral_key_rotation(3599) }

    assert_equal "The ephemeral key rotation interval must be between 3600 and 4294967.294 seconds.", error.message
    assert_raises(ArgumentError) { builder.with_ephemeral_key_rotation(4_294_968) }
    assert_raises(ArgumentError) { builder.with_ephemeral_key_rotation("3600") }
    assert_equal "The ephemeral key retention must be at least 60 seconds.",
                 assert_raises(ArgumentError) { builder.with_ephemeral_key_retention(59) }.message
    assert_raises(ArgumentError) { builder.with_ephemeral_key_retention(nil) }
    assert_raises(ArgumentError) { builder.with_service_name(".bad") }
    assert_raises(ArgumentError) { builder.with_format_provider(nil) }
    assert_raises(ArgumentError) { builder.with_key_file(2**31, "/k") }
    assert_raises(ArgumentError) { builder.with_key_file(1, "") }
    assert_raises(ArgumentError) { builder.with_key_file(1, nil) }
    assert_raises(ArgumentError) { builder.with_ephemeral_key(1.0) }
    assert_raises(ArgumentError) { builder.with_ephemeral_key(1, 9) }
    builder.with_key_file(1, "/k")

    assert_equal "A key file is already registered at version 1.",
                 assert_raises(ArgumentError) { builder.with_key_file(1, "/j") }.message
  end

  def test_setters_chain_and_store
    builder = D::KeyRingBuilder.new

    assert_same builder, builder.with_algorithm("ChaCha20Poly1305").with_ephemeral_key_storage(:native)
                                .with_ephemeral_key_rotation(3600).with_ephemeral_key_retention(60)
                                .with_service_name("svc.one").with_logger(nil)
    assert_equal CHACHA, builder.algorithm
    assert_equal 3600, builder.ephemeral_key_rotation_interval
    assert_equal "svc.one", builder.service_name
    assert_nil builder.without_ephemeral_key_rotation.ephemeral_key_rotation_interval
  end

  def test_build_refuses_incomplete_configurations
    {
      D::KeyRingBuilder.new.with_ephemeral_key(1) =>
        "A crypto provider factory is required - call with_crypto_provider_factory first.",
      DekTest.builder =>
        "At least one key file or ephemeral key is required - call with_key_file or with_ephemeral_key first.",
      DekTest.builder.with_key_file(1, "/k") =>
        "A service name is required with key files - call with_service_name first.",
      DekTest.builder.with_ephemeral_key_storage(:native).with_ephemeral_key(1) =>
        "A service name is required with native ephemeral keys - call with_service_name first."
    }.each do |builder, message|
      assert_equal message, assert_raises(HkdfGuard::InvalidOperationError) { builder.build }.message
    end
  end

  def test_a_custom_format_provider_reaches_the_ring
    format = D::DefaultFormatProvider.new(max_encrypted_length: 49)

    DekTest.builder.with_format_provider(format).with_ephemeral_key(1).build do |ring|
      assert_raises(ArgumentError) { ring.create_protector("p").encrypt(+"too long for 49") }
    end
  end

  def test_windows_compares_key_file_paths_ignoring_case
    builder = DekTest.builder.with_service_name("svc").with_key_file(1, "/keys/A").with_key_file(2, "/keys/a")

    Gem.stub(:win_platform?, true) do
      assert_raises(HkdfGuard::InvalidOperationError) { builder.build }
    end
    Gem.stub(:win_platform?, false) do
      builder.build { |ring| assert_equal [1, 2], ring.versions }
    end
  end

  def test_one_key_file_at_two_versions_is_refused
    builder = DekTest.builder.with_service_name("svc").with_key_file(1, "/keys/a").with_key_file(2, "/keys/../keys/a")
    error = assert_raises(HkdfGuard::InvalidOperationError) { builder.build }

    assert_equal "Key file '#{File.expand_path('/keys/a')}' is registered at versions 1 and 2; " \
                 "each key file holds one DEK and belongs at one version.", error.message
  end

  def test_a_key_file_above_every_ephemeral_version_needs_rotation_off
    factory = DekTest::RecordingFactory.new
    builder = DekTest.builder(factory).with_service_name("svc").with_key_file(5, "/k/v5").with_ephemeral_key(4)
    error = assert_raises(HkdfGuard::InvalidOperationError) { builder.build }

    assert_match(/\AKey file version 5 is above every ephemeral version/, error.message)
    assert_empty factory.calls
    builder.without_ephemeral_key_rotation.build { |ring| assert_equal 5, ring.current_version }
  end

  def test_builds_key_files_and_ephemeral_keys_through_the_factory
    factory = DekTest::RecordingFactory.new
    builder = DekTest.builder(factory).with_service_name("svc").with_algorithm(CHACHA)
                     .with_key_file(2, "rel/v2.key", AES).with_key_file(1, "/k/v1.key")
                     .with_ephemeral_key(3).with_ephemeral_key(4, AES)
    result = builder.build do |ring|
      assert_equal [1, 2, 3, 4], ring.versions
      assert_equal 4, ring.current_version
      assert_equal 86_400, ring.ephemeral_key_rotation_interval
      assert_equal 86_400, ring.ephemeral_key_retention
      assert_instance_of D::DataEncryptionKey, ring.get(1)
      assert_equal("ok", ring.create_protector("p").then { |p| p.decrypt(p.encrypt(+"ok")) })
      :result
    end

    assert_equal :result, result
    assert_equal [[:open_key_file, "svc", File.expand_path("/k/v1.key"), CHACHA],
                  [:open_key_file, "svc", File.expand_path("rel/v2.key"), AES],
                  [:create_ephemeral, CHACHA], [:create_ephemeral, AES]], factory.calls
  end

  def test_native_ephemeral_keys_and_rotation_off
    factory = DekTest::RecordingFactory.new
    ring = DekTest.builder(factory).with_service_name("svc").with_ephemeral_key_storage(:native)
                  .without_ephemeral_key_rotation.with_ephemeral_key(1).build

    assert_equal [[:create_native_ephemeral, "svc", AES]], factory.calls
    assert_nil ring.ephemeral_key_rotation_interval
    assert_equal 86_400, ring.ephemeral_key_retention
  ensure
    ring&.close
  end

  def test_a_ring_of_key_files_alone_never_rotates
    ring = DekTest.builder.with_service_name("svc").with_key_file(1, "/k").build

    assert_nil ring.ephemeral_key_rotation_interval
    assert_nil ring.ephemeral_key_retention
  ensure
    ring&.close
  end

  def test_a_failed_build_closes_what_it_made
    factory = DekTest::RecordingFactory.new
    factory.fail_on = ->(count, _call) { count == 2 }
    builder = DekTest.builder(factory).with_service_name("svc").with_key_file(1, "/k").with_ephemeral_key(2)

    assert_raises(HkdfGuard::CryptographicError) { builder.build }
    assert_equal 1, factory.providers.size
    assert_predicate factory.providers.first, :closed?
  end

  def test_a_duplicate_ephemeral_version_closes_the_extra_key
    factory = DekTest::RecordingFactory.new
    builder = DekTest.builder(factory).with_ephemeral_key(1).with_ephemeral_key(1)

    assert_raises(ArgumentError) { builder.build }
    assert factory.providers.all?(&:closed?)
  end

  def test_built_rings_rotate_and_retire_on_the_testing_schedule
    logger = HkdfGuardTest::RecordingLogger.new
    builder = DekTest.builder.with_ephemeral_key(1).with_logger(logger)
    builder.send(:with_ephemeral_key_rotation_for_testing, 0.02)
    builder.send(:with_ephemeral_key_retention_for_testing, 0.01)
    builder.build do |ring|
      assert(DekTest.eventually { ring.try_get(1).nil? && ring.current_version >= 3 })
      assert_includes logger.event_ids, 8
    end
  end

  def test_an_ephemeral_key_at_its_limit_rotates_the_built_ring_early
    factory = DekTest::RecordingFactory.new
    factory.budget = -> { M::EncryptionBudget.new(warning_threshold: 1, limit: 1) }
    DekTest.builder(factory).with_ephemeral_key(1).without_ephemeral_key_rotation.build do |ring|
      protector = ring.create_protector("p")
      protector.encrypt(+"x")
      assert_raises(HkdfGuard::EncryptionLimitReachedError) { protector.encrypt(+"y") }

      assert(DekTest.eventually { ring.current_version == 2 })
      assert_match(/\Aenc::v2::/, protector.encrypt(+"z"))
    end
  end
end
