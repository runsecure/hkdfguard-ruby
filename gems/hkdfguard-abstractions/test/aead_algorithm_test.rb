# frozen_string_literal: true

require_relative "test_helper"

class AeadAlgorithmTest < Minitest::Test
  AeadAlgorithm = HkdfGuard::Abstractions::AeadAlgorithm
  EphemeralKeyStorage = HkdfGuard::Abstractions::EphemeralKeyStorage

  def test_values_match_the_native_constants
    assert_equal 1, AeadAlgorithm::AES_256_GCM.value
    assert_equal 2, AeadAlgorithm::CHACHA20_POLY1305.value
    assert_equal 0, EphemeralKeyStorage::MANAGED.value
    assert_equal 1, EphemeralKeyStorage::NATIVE.value
  end

  def test_coerce_accepts_member_integer_symbol_and_name_ignoring_case
    chacha = AeadAlgorithm::CHACHA20_POLY1305

    [chacha, 2, :chacha20_poly1305, "ChaCha20Poly1305", "chacha20poly1305"].each do |value|
      assert_same chacha, AeadAlgorithm.coerce(value)
    end
    assert_same EphemeralKeyStorage::NATIVE, EphemeralKeyStorage.coerce("native")
  end

  def test_coerce_refuses_anything_else
    error = assert_raises(ArgumentError) { AeadAlgorithm.coerce(3) }

    assert_equal "Not an AeadAlgorithm: 3.", error.message
    assert_raises(ArgumentError) { AeadAlgorithm.coerce(EphemeralKeyStorage::NATIVE) }
    refute AeadAlgorithm.valid?(0)
    assert AeadAlgorithm.valid?("Aes256Gcm")
  end

  def test_members_are_frozen_and_describe_themselves
    member = AeadAlgorithm::AES_256_GCM

    assert_predicate member, :frozen?
    assert_equal "Aes256Gcm", member.to_s
    assert_equal :aes_256_gcm, member.to_sym
    assert_equal "#<HkdfGuard::Abstractions::AeadAlgorithm Aes256Gcm>", member.inspect
    assert_raises(NoMethodError) { AeadAlgorithm.new(9, "x", :x) }
  end
end
