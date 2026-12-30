# frozen_string_literal: true

require_relative "test_helper"

class ApplyToTest < Minitest::Test
  include OptionsTest

  B = HkdfGuard::DataEncryptionKey::KeyRingBuilder

  def test_copies_every_setting_onto_the_builder
    options = valid_options
    options.algorithm = "ChaCha20Poly1305"
    options.ephemeral_key_storage = "Managed"
    options.ephemeral_key_rotation_hours = 12
    options.ephemeral_key_retention_hours = 48
    options.key_files << O::KeyFileOptions.new(version: 0, path: "/etc/hkdfguard/v0.key", algorithm: "Aes256Gcm")
    builder = B.new

    assert_same builder, options.apply_to(builder)
    assert_equal "com.example.orders", builder.service_name
    assert_equal A::AeadAlgorithm::CHACHA20_POLY1305, builder.algorithm
    assert_equal A::EphemeralKeyStorage::MANAGED, builder.ephemeral_key_storage
    assert_equal [12 * 3600, 48 * 3600], [builder.ephemeral_key_rotation_interval, builder.ephemeral_key_retention]

    factory = RecordingFactory.new
    builder.with_crypto_provider_factory(factory).build do |ring|
      assert_equal [0, 1, 2], ring.versions
      assert_equal 2, ring.current_version
    end
    # The builder opens each key file by its full path, which on Windows starts with the drive.
    assert_equal([["com.example.orders", File.expand_path("/etc/hkdfguard/v0.key"), A::AeadAlgorithm::AES_256_GCM],
                  ["com.example.orders", File.expand_path("/etc/hkdfguard/v1.key"),
                   A::AeadAlgorithm::CHACHA20_POLY1305]],
                 factory.opened.sort_by { |_, path, _| path })
  end

  def test_unset_settings_keep_the_builders_defaults
    builder = O::HkdfGuardOptions.new(ephemeral_keys: [1]).apply_to(B.new)

    assert_nil builder.service_name
    assert_equal A::AeadAlgorithm::AES_256_GCM, builder.algorithm
    assert_equal [B::DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL, B::DEFAULT_EPHEMERAL_KEY_RETENTION],
                 [builder.ephemeral_key_rotation_interval, builder.ephemeral_key_retention]
  end

  def test_rotation_off
    builder = O::HkdfGuardOptions.new(ephemeral_keys: [1], disable_ephemeral_key_rotation: true).apply_to(B.new)

    assert_nil builder.ephemeral_key_rotation_interval
  end

  def test_refuses_contradicting_settings_without_applying_any
    options = O::HkdfGuardOptions.new(service_name: "svc", disable_ephemeral_key_rotation: true,
                                      ephemeral_key_rotation_hours: 24)
    builder = B.new
    error = assert_raises(ArgumentError) { options.apply_to(builder) }

    assert_match(/can't both be set/, error.message)
    assert_nil builder.service_name
    assert_raises(ArgumentError) { valid_options.apply_to(nil) }
  end

  def test_the_builder_refuses_what_validation_would
    assert_raises(ArgumentError) { O::HkdfGuardOptions.new(service_name: "bad..name").apply_to(B.new) }
    assert_raises(ArgumentError) { O::HkdfGuardOptions.new(ephemeral_key_rotation_hours: 0).apply_to(B.new) }
  end

  def test_from_configuration_to_a_built_ring
    yaml = { "HkdfGuard" => { "ServiceName" => "com.example.orders", "DisableEphemeralKeyRotation" => "true",
                              "EphemeralKeys" => ["5"] } }
    options = O::HkdfGuardOptions.from_h(yaml.fetch("HkdfGuard")).validate!

    options.apply_to(B.new).with_crypto_provider_factory(RecordingFactory.new).build do |ring|
      assert_equal 5, ring.current_version
    end
  end
end
