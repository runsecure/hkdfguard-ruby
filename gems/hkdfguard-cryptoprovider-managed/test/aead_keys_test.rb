# frozen_string_literal: true

require_relative "test_helper"

class AeadKeysTest < Minitest::Test
  include ManagedTest

  def test_kdf_input_and_key_match_the_vectors
    vector = HkdfGuardTest.vectors.fetch("chachapoly_key")
    dek = [HkdfGuardTest.vectors.fetch("dek")].pack("H*")

    assert_equal vector.fetch("kdf_input"), M::AeadKeys::CHACHA20_POLY1305_KDF_INPUT.unpack1("H*")
    assert_equal 27, M::AeadKeys::CHACHA20_POLY1305_KDF_INPUT.bytesize
    assert_equal vector.fetch("key"), M::AeadKeys.derive_chacha20_poly1305_key(dek).unpack1("H*")
  end

  def test_dek_must_be_32_bytes
    error = assert_raises(ArgumentError) { M::AeadKeys.derive_chacha20_poly1305_key("x" * 31) }

    assert_equal "The DEK must be exactly 32 bytes.", error.message
  end
end
