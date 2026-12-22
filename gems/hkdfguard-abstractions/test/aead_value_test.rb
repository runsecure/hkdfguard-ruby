# frozen_string_literal: true

require_relative "test_helper"

class AeadValueTest < Minitest::Test
  AeadValue = HkdfGuard::Abstractions::AeadValue

  def test_length_and_max_plaintext_length
    assert_equal 40, AeadValue.length(0)
    assert_equal 40, AeadValue.length(2)
    assert_equal 44, AeadValue.length(3)
    assert_equal 0, AeadValue.max_plaintext_length(0)
    assert_equal 2, AeadValue.max_plaintext_length(40)
    assert_equal 5, AeadValue.max_plaintext_length(44)
    (0..100).each { |n| assert_operator AeadValue.max_plaintext_length(AeadValue.length(n)), :>=, n }
  end

  def test_length_refuses_bad_and_oversized_lengths
    assert_raises(ArgumentError) { AeadValue.length(-1) }
    assert_raises(ArgumentError) { AeadValue.length(nil) }
    assert_raises(ArgumentError) { AeadValue.length(AeadValue::MAX_LENGTH) }
  end

  def test_the_vector_values_are_canonical_and_round_trip
    HkdfGuardTest.vectors.fetch("valid").each do |vector|
      value = vector.fetch("value")

      assert AeadValue.canonical?(value), "#{vector.fetch('id')} is canonical"
      assert_equal value, AeadValue.encode(AeadValue.decode(value))
    end
  end

  def test_non_canonical_values_are_refused
    valid = "A" * 40

    [
      "A" * 36, "A" * 41, "#{'A' * 39}*", "#{'A' * 38}=A", "#{'A' * 36}A===",
      "#{'A' * 37}B==", "#{'A' * 38}B=", "#{'A' * 38}\u00E9".b, "#{'A' * 36}\u00E9==".b,
      " #{'A' * 39}", "#{'A' * 38}\n="
    ].each { |value| refute AeadValue.canonical?(value), value.inspect }
    assert AeadValue.canonical?(valid)
    assert AeadValue.canonical?("#{'A' * 37}Q==")
    assert AeadValue.canonical?("#{'A' * 38}E=")
    assert_nil AeadValue.decode("A" * 41)
  end

  def test_encode_requires_nonce_and_tag
    assert_raises(ArgumentError) { AeadValue.encode("x" * 27) }
    assert_equal Encoding::US_ASCII, AeadValue.encode("x" * 28).encoding
  end
end
