# frozen_string_literal: true

require_relative "test_helper"

class PlaintextTest < Minitest::Test
  Plaintext = HkdfGuard::Plaintext

  # A String whose conversions to UTF-8 are counted and kept, to see each wiped.
  def spied(text, encoding)
    string = text.encode(encoding)
    copies = []
    string.define_singleton_method(:encode) { |*args| super(*args).tap { copies << _1 } }
    [string, copies]
  end

  def test_bytesize_wipes_the_copy_it_converts
    string, copies = spied("pässwörd", Encoding::UTF_16LE)

    assert_equal 10, Plaintext.bytesize(string)
    assert_equal ["\0" * 10], copies.map(&:b)
    assert_equal "pässwörd", string.encode(Encoding::UTF_8)
  end

  def test_a_conversion_error_quotes_no_bytes_and_carries_no_cause
    invalid = "\x00\xD8sec".b.force_encoding(Encoding::UTF_16LE) # a lone high surrogate, then "sec"
    [-> { Plaintext.bytesize(invalid.dup) }, -> { Plaintext.consume(invalid.dup) { flunk } }].each do |call|
      error = assert_raises(ArgumentError, &call)

      assert_equal "The plaintext isn't valid UTF-16LE text, or holds a character UTF-8 can't.", error.message
      assert_nil error.cause
    end
    string = invalid.dup
    assert_raises(ArgumentError) { Plaintext.consume(string) { flunk } }

    assert_equal "\0" * 5, string.b
  end

  def test_consume_yields_a_string_as_binary_then_wipes_it_and_restores_its_encoding
    text = +"héllo"
    seen = Plaintext.consume(text) do |bytes|
      assert_equal Encoding::BINARY, bytes.encoding
      bytes.dup
    end

    assert_equal "héllo".b, seen
    assert_equal "\0" * 6, text
    assert_equal Encoding::UTF_8, text.encoding
  end

  def test_consume_wipes_even_when_the_block_raises
    text = +"secret"
    assert_raises(RuntimeError) { Plaintext.consume(text) { raise "boom" } }

    assert_equal "\0" * 6, text
  end

  def test_consume_reads_a_frozen_string_without_changing_it
    assert_equal "abc", Plaintext.consume("abc", &:dup)
  end

  def test_consume_encodes_other_encodings_to_utf8_and_wipes_both
    text = "é".encode("UTF-16LE")
    copy = nil
    seen = Plaintext.consume(text) do |bytes|
      copy = bytes
      bytes.dup
    end

    assert_equal "é".b, seen
    assert_equal "\0\0", copy
    assert_equal "\0\0".b, text.b
  end

  def test_consume_a_secret_buffer_wipes_it
    buffer = HkdfGuard::SecretBuffer.from(+"abc")

    assert_equal "abc", Plaintext.consume(buffer, &:dup)
    assert_predicate buffer, :zero?
  ensure
    buffer&.close
  end

  def test_consume_a_closed_buffer_raises
    buffer = HkdfGuard::SecretBuffer.new(1)
    buffer.close

    assert_raises(HkdfGuard::ObjectDisposedError) { Plaintext.consume(buffer) { nil } }
  end

  def test_consume_refuses_other_types
    assert_raises(ArgumentError) { Plaintext.consume(123) { nil } }
    assert_raises(ArgumentError) { Plaintext.bytesize(123) }
  end

  def test_wipe
    text = +"abc"
    buffer = HkdfGuard::SecretBuffer.from(+"abc")
    closed = HkdfGuard::SecretBuffer.new(1).tap(&:close)

    assert_nil Plaintext.wipe(text)
    assert_equal "\0\0\0", text
    Plaintext.wipe(buffer)

    assert_predicate buffer, :zero?
    Plaintext.wipe(closed)
    Plaintext.wipe(nil)
  ensure
    buffer&.close
  end

  def test_bytesize
    assert_equal 2, Plaintext.bytesize("é")
    assert_equal 2, Plaintext.bytesize("é".encode("UTF-16LE"))
    buffer = HkdfGuard::SecretBuffer.new(5)

    assert_equal 5, Plaintext.bytesize(buffer)
  ensure
    buffer&.close
  end

  def test_to_text_takes_valid_bytes_and_replaces_invalid_ones
    bytes = +"é".b

    assert_same bytes, Plaintext.to_text(bytes)
    assert_equal Encoding::UTF_8, bytes.encoding
    invalid = +"a\xFF".b

    assert_equal "a\uFFFD", Plaintext.to_text(invalid)
    assert_equal "\0\0", invalid.b
  end

  def test_buffer_to_text
    buffer = HkdfGuard::SecretBuffer.from(+"text")

    assert_equal "text", Plaintext.buffer_to_text(buffer)
    assert_equal "text", buffer.read
  ensure
    buffer&.close
  end
end
