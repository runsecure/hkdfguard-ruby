# frozen_string_literal: true

require_relative "test_helper"

class JsonScannerTest < Minitest::Test
  include CacheTest

  Scanner = HkdfGuard::Cache::JsonScanner

  def valid?(json)
    scanner = Scanner.new(json.b)
    scanner.skip_value(0)
    scanner.finish!
    true
  rescue Scanner::SyntaxError
    false
  end

  def test_accepts_rfc_8259_json
    ['{"a":[]}', '{"a":[1, -0.5e-3, 2E+2, true, false, null, "s", {}, [[]]]}', " {\t\"a\"\r\n:\"\\u20ac\"} ", "[]",
     '"\ud83d\ude00"', "0", "-1"].reject { |json| valid?(json) }.then { |refused| assert_empty refused }
  end

  def test_refuses_anything_else
    ['{"a":tru}', '{"a":-}', '{"a":nul}', "[1 2]", "[1,]", '{"a" 1}', '{"a":1 "b":2}', "{,}", "{1:2}", "01", "1.",
     ".5", "+1", "'a'", '"\x"', "\"\x01\"", '"\ud800"', '"\udc00"', '"\ud800\u0041"', "{", "", "  ", "[1}", "x",
     "\"\xC0\x80\"", "\"\xED\xA0\x80\""].select { |json| valid?(json) }.then { |accepted| assert_empty accepted }
  end

  def test_nesting_deeper_than_the_limit_is_refused
    assert valid?(("[" * 64) + ("]" * 64))
    refute valid?(("[" * 65) + ("]" * 65))
    assert valid?("#{'{"a":' * 64}1#{'}' * 64}")
    refute valid?("#{'{"a":' * 65}1#{'}' * 65}")
  end

  def test_copies_unescaped_values_of_every_width_into_a_secret_buffer
    json = '["A\u00e9\u20ac\ud83d\ude00\\/\b\f\n\r\t", 12.5]'.b
    scanner = Scanner.new(json)
    values = []
    scanner.send(:open!, 0x5B, 1)
    values << scanner.copy_value(*scanner.string_token)
    scanner.send(:expect!, 0x2C)
    values << scanner.copy_value(*scanner.scalar_token)

    assert_equal "Aé€😀/\b\f\n\r\t".b, values[0].read
    assert_equal "12.5", values[1].read
    assert(values.all?(HkdfGuard::SecretBuffer))
  end

  def test_reports_the_line_and_byte_of_a_position
    scanner = Scanner.new("ab\ncd\nef".b)

    assert_equal [0, 0], scanner.line_and_byte(0)
    assert_equal [0, 2], scanner.line_and_byte(2)
    assert_equal [1, 0], scanner.line_and_byte(3)
    assert_equal [2, 1], scanner.line_and_byte(7)
  end

  def test_a_syntax_error_names_only_a_position
    error = assert_raises(Scanner::SyntaxError) { Scanner.new('{"secret":"s3cr\qt"}'.b).skip_value(0) }

    assert_equal 16, error.position
    assert_equal "Invalid JSON at byte 16.", error.message
  end
end
