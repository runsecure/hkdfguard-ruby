# frozen_string_literal: true

require "test_helper"
require "stringio"

class ReaderTest < Minitest::Test
  include ResolverTestSupport

  def reader(token = R::DefaultToken.new) = R::ConfigurationItemReader.new(token)

  def test_strings_bytes_buffers_and_streams_give_the_same_keys
    text = "Server=${ Host };Password=${Db:Password} #{CAFE} ${#{CAFE}}"
    expected = ["Host", "Db:Password", CAFE]

    both(text).each { |form| assert_equal expected, reader.read_keys(form) }
    assert_equal expected, reader.read_keys(text.encode("UTF-16LE"))
    assert_equal expected, reader.read_keys_from(StringIO.new(text.b))
  end

  def test_a_stream_is_read_from_its_position_with_its_encoding_and_left_open
    io = StringIO.new("${skipped} ${read}".b)
    io.read(11)

    assert_equal ["read"], reader.read_keys_from(io)
    refute_predicate io, :closed?
    assert_equal [CAFE],
                 reader.read_keys_from(StringIO.new("${#{CAFE}}".encode("ISO-8859-1").b), encoding: "ISO-8859-1")
  end

  BOM_TEXT = "${ #{CAFE} \u{1F600} }".freeze
  BOM_KEY = "#{CAFE} \u{1F600}".freeze

  def test_a_byte_order_mark_selects_the_encoding
    {
      BOM_TEXT.b => [BOM_KEY],
      "\xEF\xBB\xBF".b + BOM_TEXT.b => [BOM_KEY],
      "\xFF\xFE".b + BOM_TEXT.encode("UTF-16LE").b => [BOM_KEY],
      "\xFE\xFF".b + BOM_TEXT.encode("UTF-16BE").b => [BOM_KEY],
      "\xFF\xFE\x00\x00".b + BOM_TEXT.encode("UTF-32LE").b => [BOM_KEY],
      "\x00\x00\xFE\xFF".b + BOM_TEXT.encode("UTF-32BE").b => [BOM_KEY],
      "\xEF\xBB\xBF".b => [],
      "".b => [],
      "${ caf\xE9 }".b => ["caf#{REPLACEMENT}"],
      "\xEF\xBB".b => []
    }.each { |data, keys| assert_equal keys, reader.read_keys_from(StringIO.new(data)), data.inspect }
    assert_equal [BOM_KEY], reader.read_keys_from(StringIO.new("\xEF\xBB\xBF".b + BOM_TEXT.b), encoding: "ISO-8859-1")
    assert_equal ["x#{REPLACEMENT}"], reader.read_keys_from(StringIO.new("${x\xFF}".b), encoding: "Shift_JIS")
  end

  def test_invalid_utf8_is_replaced_per_maximal_subpart
    {
      "${a\xFFb}" => "a#{REPLACEMENT}b",
      "${a\xE0\x80b}" => "a#{REPLACEMENT * 2}b",
      "${a\xF0\x9F\x98b}" => "a#{REPLACEMENT}b",
      "${\xED\xA0\x80}" => REPLACEMENT * 3,
      "${a\xC0\xAFb}" => "a#{REPLACEMENT * 2}b",
      "${a\xE2\x82}" => "a#{REPLACEMENT}"
    }.each { |text, key| assert_equal [key], reader.read_keys(text.b), text.b.inspect }
  end

  def test_keys_are_trimmed_of_exactly_dotnets_whitespace
    {
      "${\u00A0Name\u3000}" => ["Name"],
      "${\u0085\u2028Name\u2029\v\f\r}" => ["Name"],
      "${\u1680\u2000\u200A\u202F\u205FName}" => ["Name"],
      "${\u200BName}" => ["\u200BName"],
      "${\u00A0\u2003}" => [],
      "${\u001CName\u001F}" => ["\u001CName\u001F"],
      "${\0Name\0}" => ["\0Name\0"]
    }.each { |text, keys| assert_equal keys, reader.read_keys(text), text.inspect }
  end

  def test_empty_unterminated_and_escaped_items_are_skipped
    {
      "" => [], "no items" => [], "${} ${ } ${a}" => ["a"], "${a} ${unterminated" => ["a"],
      "${a}${b}" => %w[a b], "$${a} ${b} $${" => ["b"], "$$${a} $${b ${c}}" => ["c"]
    }.each { |text, keys| assert_equal keys, reader.read_keys(text), text }
  end

  def test_keys_are_the_most_recent_reads
    reader = reader()

    assert_empty reader.keys
    reader.read_keys("${a}")
    reader.read_keys("${b}")
    keys = reader.keys
    keys << "mutated"

    assert_equal ["b"], reader.keys
    assert_equal %w[a b c], reader.read_keys_all(["${a}", "${b}", "${".b, "c}${c}"])
    assert_equal %w[a b c], reader.keys
  end

  def test_a_custom_token_and_escape
    token = R::ConfigurationItemTokenBase.new(start_sequence: "{{", end_sequence: "}}", escape_sequence: "\\")

    assert_equal %w[a c], reader(token).read_keys("{{a}} ${b} \\{{x}} {{ c }}")
    assert_equal ["Name"], reader(R::ConfigurationItemTokenBase.new).read_keys("$${Name}")
  end

  def test_tokens_and_arguments_are_checked
    token = R::DefaultToken.new

    assert_equal ["${", "}", "$"], [token.start_sequence, token.end_sequence, token.escape_sequence]
    assert_predicate token, :frozen?
    assert_nil R::ConfigurationItemTokenBase.new.escape_sequence
    [{ start_sequence: "" }, { end_sequence: "" }, { start_sequence: nil }, { end_sequence: 1 },
     { escape_sequence: "" }, { escape_sequence: 1 }].each do |options|
      assert_raises(ArgumentError, options.inspect) { R::ConfigurationItemTokenBase.new(**options) }
    end
    assert_raises(ArgumentError) { R::ConfigurationItemReader.new(nil) }
    assert_raises(ArgumentError) { reader.read_keys(nil) }
    assert_raises(ArgumentError) { reader.read_keys_from(nil) }
    assert_raises(ArgumentError) { reader.read_keys_all("one") }
    assert_raises(ArgumentError) { reader.read_keys_all(nil) }
    assert_raises(ArgumentError) { reader.read_keys_all(["a", nil]) }
    assert_raises(NotImplementedError) { Object.new.extend(R::KeyReader).keys }
  end
end
