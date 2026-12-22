# frozen_string_literal: true

require_relative "test_helper"

class DefaultFormatProviderTest < Minitest::Test
  include DekTest

  VALUE = "A" * 40

  def setup
    @format = D::DefaultFormatProvider.new
  end

  def test_format_and_parse
    stored = @format.format(7, VALUE)

    assert_equal "enc::v7::#{VALUE}", stored
    assert_equal Encoding::UTF_8, stored.encoding
    parsed = @format.parse(stored)

    assert_equal 7, parsed.key_version
    assert_equal VALUE, parsed.value
    assert_equal Encoding::BINARY, parsed.value.encoding
    assert_equal(-2_147_483_648, @format.parse(@format.format(-2_147_483_648, VALUE)).key_version)
    assert_equal 2_147_483_647, @format.parse("enc::v2147483647::#{VALUE}").key_version
    assert_equal 0, @format.parse("enc::v0::#{VALUE}").key_version
  end

  def test_format_refuses_bad_versions_and_oversized_values
    assert_raises(ArgumentError) { @format.format(2**31, VALUE) }
    assert_raises(ArgumentError) { @format.format("1", VALUE) }
    small = D::DefaultFormatProvider.new(max_encrypted_length: 49)

    assert_equal 49, small.format(1, VALUE).bytesize
    error = assert_raises(ArgumentError) { small.format(10, VALUE) }
    assert_equal "The formatted value would be 50 characters, over the 49-character limit.", error.message
  end

  def test_constructor_needs_a_positive_limit
    assert_raises(ArgumentError) { D::DefaultFormatProvider.new(max_encrypted_length: 0) }
    assert_raises(ArgumentError) { D::DefaultFormatProvider.new(max_encrypted_length: "1") }
    assert_equal 4096, @format.max_encrypted_length
    assert_equal "#<HkdfGuard::DataEncryptionKey::DefaultFormatProvider max 4096>", @format.inspect
  end

  def test_each_version_has_one_spelling
    ["v007", "v-0", "v+1", "v 1", "v1 ", "v2147483648", "v-2147483649", "v", "x1", "V1", "v1.0", "v١"].each do |version|
      error = assert_raises(HkdfGuard::FormatError, version) { @format.parse("enc::#{version}::#{VALUE}") }
      assert_equal "Invalid encrypted format. Expected 'enc::v<version>::<base64>'.", error.message
    end
  end

  def test_refuses_other_shapes
    ["", "enc", "enc::v1", "ENC::v1::#{VALUE}", "xenc::v1::#{VALUE}", " enc::v1::#{VALUE}",
     "enc:v1::#{VALUE}"].each do |stored|
      assert_raises(HkdfGuard::FormatError, stored) { @format.parse(stored) }
    end
    assert_raises(ArgumentError) { @format.parse(nil) }
  end

  def test_refuses_non_canonical_values
    ["enc::v1::#{'A' * 39}", "enc::v1::#{VALUE}::x", "enc::v1::#{VALUE}\n", "enc::v1::#{'A' * 38}=A"].each do |stored|
      error = assert_raises(HkdfGuard::FormatError, stored) { @format.parse(stored) }
      assert_equal D::DefaultFormatProvider::NOT_CANONICAL, error.message
    end
  end

  def test_refuses_oversized_input_counting_utf16_units
    small = D::DefaultFormatProvider.new(max_encrypted_length: 50)
    error = assert_raises(HkdfGuard::FormatError) { small.parse("x" * 51) }

    assert_equal "Encrypted value is 51 characters, over the 50-character limit.", error.message
    # 25 characters in 100 bytes: within the limit as .NET counts it, so it fails as a format instead.
    assert_raises(HkdfGuard::FormatError) { small.parse("😀" * 25) }
    assert_equal "Encrypted value is 52 characters, over the 50-character limit.",
                 assert_raises(HkdfGuard::FormatError) { small.parse("😀" * 26) }.message
    assert_equal "Encrypted value is 51 characters, over the 50-character limit.",
                 assert_raises(HkdfGuard::FormatError) { small.parse("\xFF".b * 51) }.message
    assert_equal "Encrypted value is 51 characters, over the 50-character limit.",
                 assert_raises(HkdfGuard::FormatError) { small.parse("\xFF".dup.force_encoding("UTF-8") * 51) }.message
  end

  def test_max_decrypted_length
    assert_equal 2, @format.max_decrypted_length("enc::v1::#{VALUE}")
    assert_equal 5, @format.max_decrypted_length("enc::v1::#{'A' * 44}")
    assert_raises(HkdfGuard::FormatError) { @format.max_decrypted_length("enc::v1::abc") }
    assert_raises(HkdfGuard::FormatError) { @format.max_decrypted_length("plain") }
  end

  def test_format_marker_allows_leading_whitespace_and_byte_order_marks
    ["enc::v1::x", "  enc::v", "\uFEFFenc::v1", " \uFEFF\u00A0enc::v9", "enc::v1".b,
     "\uFEFF\uFEFFenc::v2"].each do |value|
      assert @format.format_marker?(value), "#{value.inspect} is marked"
    end
    ["enc::x", "plain", "ENC::v1", "", "\xFFenc::v1".b, "e\xFFnc::v1".b].each do |value|
      refute @format.format_marker?(value), value.inspect
    end
  end

  def test_spans_and_sensitive_lengths
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION) do
        stored = @format.format(3, VALUE)
        @format.parse(stored)
        @format.max_decrypted_length("é#{stored}") rescue nil # rubocop:disable Style/RescueModifier
      end
      @format.parse("enc::v3::#{VALUE}")

      assert_equal({ "hkdfguard.operation.name" => "hkdfguard.data_protection.format.format",
                     "hkdfguard.key_version" => 3, "hkdfguard.value_length" => 40 },
                   provider.named("hkdfguard.data_protection.format.format").first.events.first.last)
      parses = provider.named("hkdfguard.data_protection.format.parse")

      assert_equal 49, parses.first.events.first.last["hkdfguard.encrypted_length"]
      assert_empty parses.last.events
      max = provider.named("hkdfguard.data_protection.format.get_max_decrypted_length").first

      assert_equal 50, max.events.first.last["hkdfguard.encrypted_length"]
      assert_equal(["HkdfGuard::FormatError"], max.exceptions.map { |e| e.class.name })
    end
  end
end
