# frozen_string_literal: true

require_relative "test_helper"

class TextTest < Minitest::Test
  Text = HkdfGuard::Abstractions::Text

  def test_strict_utf8_reads_byte_strings_as_utf8_and_converts_other_encodings
    assert_equal "café", Text.strict_utf8("café".b, "name")
    assert_equal Encoding::UTF_8, Text.strict_utf8("abc".encode("US-ASCII"), "name").encoding
    assert_equal "café", Text.strict_utf8("café".encode("UTF-16LE"), "name")
    assert_equal "é", Text.strict_utf8("\xE9".dup.force_encoding("ISO-8859-1"), "name")
  end

  def test_strict_utf8_refuses_invalid_text_and_non_strings
    error = assert_raises(ArgumentError) { Text.strict_utf8("\xFF".b, "name") }
    assert_equal "The name is not valid UTF-8 text.", error.message
    # Second-review nit: no cause, since Ruby's conversion error quotes the bytes it stopped at.
    converted = assert_raises(ArgumentError) { Text.strict_utf8("\xFF".dup.force_encoding("Shift_JIS"), "name") }
    assert_nil converted.cause
    # An unpaired surrogate, as a .NET string may hold.
    lone = "\x00\xD8".dup.force_encoding("UTF-16LE")
    assert_raises(ArgumentError) { Text.strict_utf8(lone, "key") }
    assert_equal "The key must be a String.", assert_raises(ArgumentError) { Text.strict_utf8(:key, "key") }.message
  end

  def test_ascii_upcase_changes_only_ascii_letters
    assert_equal "ABC-É".b, Text.ascii_upcase_bytes("abc-É")
    assert_equal "ABCé".b, Text.ascii_upcase_bytes("aBcé")
  end

  def test_trim_removes_dotnet_whitespace_only
    assert_equal "x y", Text.trim("\u00A0\t\n x y\u3000\u2029")
    assert_equal "x \u00A0", Text.trim_start(" \u2000x \u00A0")
    # A BOM isn't whitespace to .NET.
    assert_equal "\uFEFFx", Text.trim("\uFEFFx ")
    assert_equal "", Text.trim(" \u0085 ")
  end

  def test_utf16_length_counts_code_units
    assert_equal 3, Text.utf16_length("a😀")
    assert_equal 0, Text.utf16_length("")
  end

  def test_decode_utf8_substitutes_replacement_characters
    assert_equal "a\uFFFDb", Text.decode_utf8("a\xFFb".b)
    assert_equal "é", Text.decode_utf8("é".b)
  end
end
