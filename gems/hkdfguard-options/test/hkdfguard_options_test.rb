# frozen_string_literal: true

require_relative "test_helper"
require "logger"
require "stringio"

class HkdfGuardOptionsTest < Minitest::Test
  include OptionsTest

  def validation_failures(**changes)
    options = valid_options
    changes.each { |name, value| options.public_send(:"#{name}=", value) }
    options.validate
  end

  def test_valid_options_succeed
    assert_empty valid_options.validate
    assert_same valid_options.class, valid_options.validate!.class
  end

  def test_service_name
    expected = { ".service" => "can't start with '.'", "my..service" => "can't contain '..'", "my-service" => "U+002D",
                 nil => "A service name is required.", "" => "A service name is required.", "   " => "U+0020" }
    expected.each do |name, text|
      found = validation_failures(service_name: name).select do |f|
        f.start_with?("ServiceName is invalid: ") && f.include?(text)
      end

      refute_empty found, name.inspect
    end
  end

  def test_rotation_and_retention_hours
    [1, 24, 1193].each { |hours| assert_empty validation_failures(ephemeral_key_rotation_hours: hours) }
    [0, -1, 1194, "24"].each do |hours|
      assert_equal ["EphemeralKeyRotationHours must be between 1 and 1193."],
                   validation_failures(ephemeral_key_rotation_hours: hours)
    end
    [1, 24, 24 * 365, 87_600].each { |hours| assert_empty validation_failures(ephemeral_key_retention_hours: hours) }
    [0, -1, 87_601, (2**31) - 1].each do |hours|
      assert_equal ["EphemeralKeyRetentionHours must be between 1 and 87600."],
                   validation_failures(ephemeral_key_retention_hours: hours)
    end
  end

  def test_rotation_off_and_scheduled_conflict
    found = validation_failures(disable_ephemeral_key_rotation: true, ephemeral_key_rotation_hours: 24)

    assert_equal ["DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set: one turns rotation " \
                  "off, the other schedules it."], found
  end

  def test_key_sources
    assert_equal ["At least one key file or ephemeral key is required."],
                 validation_failures(key_files: [], ephemeral_keys: [])
    assert_includes validation_failures(service_name: nil),
                    "ServiceName is required with key files: it names the KEK they are wrapped under."
    native = validation_failures(service_name: nil, key_files: [], ephemeral_key_storage: "Native")

    assert_includes native,
                    "ServiceName is required with native ephemeral keys: it names the KEK they are wrapped under."
    assert_empty validation_failures(key_files: [], ephemeral_key_storage: :managed)
    assert_empty validation_failures(ephemeral_key_storage: HkdfGuard::Abstractions::EphemeralKeyStorage::NATIVE)
  end

  def test_algorithms_and_storage
    ["Aes256Gcm", "chacha20poly1305", :aes_256_gcm, 2, A::AeadAlgorithm::CHACHA20_POLY1305].each do |algorithm|
      assert_empty validation_failures(algorithm: algorithm)
    end
    assert_equal ["Algorithm must be Aes256Gcm or ChaCha20Poly1305."], validation_failures(algorithm: "Aes128")
    assert_equal ["EphemeralKeyStorage must be Managed or Native."], validation_failures(ephemeral_key_storage: "Disk")
  end

  def test_key_files
    files = [O::KeyFileOptions.new(version: 1, path: " "),
             O::KeyFileOptions.new(version: 3, path: "/k", algorithm: "X")]

    assert_equal ["KeyFiles version 1 is missing a path.",
                  "KeyFiles version 3 has an unknown algorithm; it must be Aes256Gcm or ChaCha20Poly1305.",
                  "KeyFiles version 3 is above every ephemeral version, so the first scheduled rotation would " \
                  "replace it as the current version and new values would be encrypted under a key that does not " \
                  "survive a restart. Register an ephemeral key at a version above every key file, or set " \
                  "DisableEphemeralKeyRotation."], validation_failures(key_files: files)
    chacha = O::KeyFileOptions.new(version: 3, path: "/k", algorithm: :chacha20_poly1305)

    assert_empty validation_failures(key_files: [chacha], disable_ephemeral_key_rotation: true)
  end

  def test_duplicate_versions
    files = [O::KeyFileOptions.new(version: 1, path: "/a"), O::KeyFileOptions.new(version: 1, path: "/b")]
    found = validation_failures(key_files: files, ephemeral_keys: [2, 2])

    assert_equal ["Version 1 is registered more than once across KeyFiles/EphemeralKeys.",
                  "Version 2 is registered more than once across KeyFiles/EphemeralKeys."], found
  end

  def test_validate_bang_lists_every_failure
    options = valid_options
    options.service_name = nil
    options.ephemeral_key_rotation_hours = 0
    error = assert_raises(O::ValidationError) { options.validate! }

    assert_equal 3, error.failures.size
    assert_kind_of HkdfGuard::Error, error
    assert_kind_of ArgumentError, error
    assert_equal "HkdfGuard options are invalid: #{error.failures.join(' ')}", error.message
  end

  def test_unknown_constructor_options_are_refused
    assert_raises(ArgumentError) { O::HkdfGuardOptions.new(serviceName: "x") }
  end

  # from_h

  def test_from_h_reads_dotnet_pascal_case
    options = O::HkdfGuardOptions.from_h(
      { "ServiceName" => "com.example.orders", "Algorithm" => "ChaCha20Poly1305", "EphemeralKeyStorage" => "Native",
        "EphemeralKeyRotationHours" => "12", "EphemeralKeyRetentionHours" => 48,
        "DisableEphemeralKeyRotation" => "False",
        "KeyFiles" => [{ "Version" => "1", "Path" => "/etc/hkdfguard/v1.key", "Algorithm" => "Aes256Gcm" }],
        "EphemeralKeys" => { "1" => "3", "0" => 2 } }, strict: true
    )

    assert_equal "com.example.orders", options.service_name
    assert_equal "ChaCha20Poly1305", options.algorithm
    assert_equal "Native", options.ephemeral_key_storage
    assert_equal [12, 48, false], [options.ephemeral_key_rotation_hours, options.ephemeral_key_retention_hours,
                                   options.disable_ephemeral_key_rotation]
    assert_equal [O::KeyFileOptions.new(version: 1, path: "/etc/hkdfguard/v1.key", algorithm: "Aes256Gcm")],
                 options.key_files
    assert_equal [2, 3], options.ephemeral_keys
    assert_empty options.validate
  end

  def test_from_h_reads_snake_case_symbols_and_any_case
    options = O::HkdfGuardOptions.from_h(SERVICENAME: "svc2", disable_ephemeral_key_rotation: true,
                                         key_files: [{ version: 4, path: "/k" }], ephemeral_keys: nil,
                                         ephemeral_key_rotation_hours: "")

    assert_equal "svc2", options.service_name
    assert options.disable_ephemeral_key_rotation
    assert_equal [O::KeyFileOptions.new(version: 4, path: "/k")], options.key_files
    assert_empty options.ephemeral_keys
    assert_nil options.ephemeral_key_rotation_hours
    refute O::HkdfGuardOptions.from_h("DisableEphemeralKeyRotation" => nil).disable_ephemeral_key_rotation
    assert O::HkdfGuardOptions.from_h("DisableEphemeralKeyRotation" => " TRUE ").disable_ephemeral_key_rotation
    assert_nil O::HkdfGuardOptions.from_h("Algorithm" => nil).algorithm
    assert_nil O::HkdfGuardOptions.from_h("KeyFiles" => [{ "Path" => "/k", "Algorithm" => nil }]).key_files[0].algorithm
  end

  def test_from_h_refuses_values_of_the_wrong_kind
    { { "EphemeralKeyRotationHours" => "abc" } => "EphemeralKeyRotationHours must be a whole number: \"abc\".",
      { "EphemeralKeyRotationHours" => 1.5 } => "EphemeralKeyRotationHours must be a whole number: 1.5.",
      { "DisableEphemeralKeyRotation" => "yes" } => "DisableEphemeralKeyRotation must be true or false: \"yes\".",
      { "KeyFiles" => "x" } => "KeyFiles must be a list.",
      { "KeyFiles" => ["x"] } => "Each of KeyFiles must be a Hash.",
      { "KeyFiles" => [{ "Version" => "v1" }] } => "KeyFiles:Version must be a whole number: \"v1\".",
      { "EphemeralKeys" => { "a" => 1 } } => "EphemeralKeys index must be a whole number: \"a\".",
      { "EphemeralKeys" => [nil] } => "EphemeralKeys must be a whole number: nil." }.each do |hash, message|
      error = assert_raises(ArgumentError, hash.inspect) { O::HkdfGuardOptions.from_h(hash) }

      assert_equal message, error.message
    end
    assert_raises(ArgumentError) { O::HkdfGuardOptions.from_h([]) }
  end

  MISSPELLED = { "ServiceName" => "svc", "EphemeralKeyStorag" => "Native",
                 "KeyFiles" => [{ "Version" => 1, "Path" => "/k/v1.key" },
                                { "Version" => 2, "Pth" => "/k/v2.key" }] }.freeze

  def test_strict_refuses_every_unknown_key_by_its_path
    error = assert_raises(ArgumentError) { O::HkdfGuardOptions.from_h(MISSPELLED, strict: true) }

    assert_equal "Unknown HkdfGuard options: EphemeralKeyStorag, KeyFiles:1:Pth. Check the spelling: a setting " \
                 "under a key it doesn't know keeps its default.", error.message
    error = assert_raises(ArgumentError) { O::HkdfGuardOptions.from_h({ Algoritm: "x" }, strict: true) }

    assert_match(/\AUnknown HkdfGuard option: Algoritm\. /, error.message)
  end

  def test_without_strict_unknown_keys_are_ignored_after_a_warning
    options = nil
    assert_output(nil, "HkdfGuard: ignoring unknown options EphemeralKeyStorag, KeyFiles:1:Pth; their settings " \
                       "keep their defaults. HkdfGuardOptions.from_h(hash, strict: true) refuses them.\n") do
      options = O::HkdfGuardOptions.from_h(MISSPELLED)
    end

    assert_nil options.ephemeral_key_storage
    assert_equal [1, 2], options.key_files.map(&:version)
    assert_equal "", options.key_files.last.path
    assert_output(nil, /\AHkdfGuard: ignoring unknown option Algoritm; /) { O::HkdfGuardOptions.from_h(Algoritm: 1) }
    assert_output(nil, "") { O::HkdfGuardOptions.from_h("ServiceName" => "svc") }
  end

  def test_one_hash_or_bare_pairs_not_both
    assert_equal "svc", O::HkdfGuardOptions.from_h(service_name: "svc", strict: true).service_name
    error = assert_raises(ArgumentError) { O::HkdfGuardOptions.from_h({ "ServiceName" => "a" }, service_name: "b") }

    assert_equal "Pass the HkdfGuard options as one Hash.", error.message
  end

  def test_without_strict_a_logger_gets_the_warning
    log = StringIO.new
    logger = Logger.new(log)
    logger.formatter = ->(severity, _, _, message) { "#{severity} #{message.event_id} #{message}\n" }

    assert_output(nil, "") { O::HkdfGuardOptions.from_h(MISSPELLED, logger: logger) }
    assert_equal "WARN 100 Ignored unknown HkdfGuard options EphemeralKeyStorag, KeyFiles:1:Pth; their settings keep " \
                 "their defaults.\n", log.string
  end

  # One option under two spellings: strict mode exists so a setting never silently falls to the
  # weaker value, whichever spelling a reader would take as the one that counts.
  TWICE = { "EphemeralKeyStorage" => "Native", "ephemeral_key_storage" => "Managed",
            "KeyFiles" => [{ "Version" => 1, "Path" => "/k/v1.key", "path" => "/elsewhere/v1.key" }] }.freeze

  def test_strict_refuses_an_option_given_under_two_spellings
    error = assert_raises(ArgumentError) { O::HkdfGuardOptions.from_h(TWICE, strict: true) }

    assert_equal "HkdfGuard options given twice, under two spellings: ephemeral_key_storage (after " \
                 "EphemeralKeyStorage), KeyFiles:0:path (after KeyFiles:0:Path). Give each option once.", error.message
    error = assert_raises(ArgumentError) do
      O::HkdfGuardOptions.from_h({ ServiceName: "a", service_name: "b" }, strict: true)
    end

    assert_equal "HkdfGuard option given twice, under two spellings: service_name (after ServiceName). Give each " \
                 "option once.", error.message
  end

  def test_without_strict_the_first_spelling_counts_after_a_warning
    options = nil
    assert_output(nil, "HkdfGuard: ignoring options given a second time under another spelling: " \
                       "ephemeral_key_storage (after EphemeralKeyStorage), KeyFiles:0:path (after " \
                       "KeyFiles:0:Path); the first spelling's settings apply. HkdfGuardOptions.from_h(hash, " \
                       "strict: true) refuses them.\n") do
      options = O::HkdfGuardOptions.from_h(TWICE)
    end

    assert_equal "Native", options.ephemeral_key_storage
    assert_equal "/k/v1.key", options.key_files.first.path
    warning = /\AHkdfGuard: ignoring an option given a second time .*: KeyFiles:0:Path \(after KeyFiles:0:path\);/
    assert_output(nil, warning) do
      O::HkdfGuardOptions.from_h(KeyFiles: [{ path: "/a", Path: "/b" }])
    end
  end

  def test_without_strict_a_logger_gets_the_second_spelling_warning
    log = StringIO.new
    logger = Logger.new(log)
    logger.formatter = ->(severity, _, _, message) { "#{severity} #{message.event_id} #{message}\n" }

    assert_output(nil, "") { O::HkdfGuardOptions.from_h(TWICE.merge("Algoritm" => "x"), logger: logger) }
    assert_equal "WARN 100 Ignored unknown HkdfGuard options Algoritm; their settings keep their defaults.\n" \
                 "WARN 101 Ignored HkdfGuard options given a second time under another spelling: " \
                 "ephemeral_key_storage (after EphemeralKeyStorage), KeyFiles:0:path (after KeyFiles:0:Path); the " \
                 "first spelling's settings apply.\n", log.string
  end
end
