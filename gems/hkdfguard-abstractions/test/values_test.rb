# frozen_string_literal: true

require_relative "test_helper"

class KeyTrackingValueTest < Minitest::Test
  def test_freezes_a_copy_and_compares_by_identity
    value = +"abc"
    tracked = HkdfGuard::Abstractions::KeyTrackingValue.new(key_version: 3, value: value)
    value << "d"

    assert_equal "abc", tracked.value
    assert_predicate tracked, :frozen?
    refute_equal tracked, HkdfGuard::Abstractions::KeyTrackingValue.new(key_version: 3, value: "abc")
    assert_equal "#<HkdfGuard::Abstractions::KeyTrackingValue v3 3 bytes>", tracked.inspect
  end
end

class ServiceNamesTest < Minitest::Test
  ServiceNames = HkdfGuard::Abstractions::ServiceNames

  def test_valid_names
    %w[a com.example.app A1.b2.C3].each { |name| assert ServiceNames.valid?(name), "#{name} is valid" }
    assert ServiceNames.valid?("a" * 128)
  end

  def test_messages_match_the_dotnet_port
    {
      nil => "A service name is required.",
      "" => "A service name is required.",
      "a" * 129 => "A service name is at most 128 characters; this one is 129.",
      ".a" => "A service name can't start with '.'.",
      "a..b" => "A service name can't contain '..'.",
      "a-b" => "A service name may contain only ASCII letters, digits and '.'; it has U+002D at position 1.",
      "aé" => "A service name may contain only ASCII letters, digits and '.'; it has U+00E9 at position 1.",
      "😀a_" => "A service name may contain only ASCII letters, digits and '.'; it has U+D83D at position 0.",
      "a😀_" => "A service name may contain only ASCII letters, digits and '.'; it has U+D83D at position 1."
    }.each { |name, message| assert_equal message, ServiceNames.problem(name), name.inspect }
    assert_equal "A service name is at most 128 characters; this one is 130.",
                 ServiceNames.problem("#{'a' * 128}😀")
  end

  def test_validate
    assert_equal "a.b", ServiceNames.validate!("a.b")
    assert_equal "service_name is required.", assert_raises(ArgumentError) { ServiceNames.validate!(nil) }.message
    assert_equal "A service name can't start with '.'.",
                 assert_raises(ArgumentError) { ServiceNames.validate!(".x", "name") }.message
  end
end

class ProtectedConfigurationPurposeTest < Minitest::Test
  Purpose = HkdfGuard::Abstractions::ProtectedConfigurationPurpose

  def test_purpose_upcases_ascii_only
    assert_equal "HkdfGuard.EncryptedConfiguration:DB:PASSWORD", Purpose.for("Db:Password")
    assert_equal "HkdfGuard.EncryptedConfiguration:CAFé", Purpose.for("café")
    assert_equal Encoding::UTF_8, Purpose.for("x").encoding
    assert_equal "HkdfGuard.EncryptedConfiguration:CAFé".b, Purpose.aad_for("café")
    assert_equal Encoding::BINARY, Purpose.aad_for("x").encoding
  end

  def test_refuses_empty_and_invalid_keys
    assert_equal "The configuration key must not be empty.", assert_raises(ArgumentError) { Purpose.for("") }.message
    assert_raises(ArgumentError) { Purpose.for(nil) }
    assert_raises(ArgumentError) { Purpose.for("\xFF".b) }
  end
end
