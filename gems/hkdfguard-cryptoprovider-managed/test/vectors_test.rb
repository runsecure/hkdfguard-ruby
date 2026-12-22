# frozen_string_literal: true

require_relative "test_helper"

# The cross-implementation AEAD vectors (hkdfguard-native-mac docs/specs): the same values the
# native library, and every other port, must produce and accept.
class VectorsTest < Minitest::Test
  include ManagedTest

  HkdfGuardTest.vectors.fetch("valid").each do |vector|
    define_method("test_valid_#{vector.fetch('id').tr('-', '_')}") do
      provider = M::InMemoryCryptoProvider.send(:from_dek, vector.fetch("algorithm"), ManagedTest.vector_dek,
                                                nonce_source: ManagedTest.fixed_nonce(vector.fetch("nonce")))
      aad = [vector.fetch("aad")].pack("H*")
      plaintext = [vector.fetch("plaintext")].pack("H*")

      assert_equal vector.fetch("value"), provider.encrypt(plaintext.dup, aad)
      decrypted = provider.decrypt(vector.fetch("value"), aad)

      assert_equal plaintext, decrypted.read
    ensure
      decrypted&.close
      provider&.close
    end
  end

  EXPECTED = {
    "CIPHERTEXT_AUTH_FAILED" => HkdfGuard::AuthenticationTagMismatchError,
    "CIPHERTEXT_MALFORMED" => ArgumentError
  }.freeze

  HkdfGuardTest.vectors.fetch("invalid").each do |vector|
    define_method("test_invalid_#{vector.fetch('id').tr('-', '_')}") do
      # An unknown algorithm is refused when the key is made, before any value is read.
      if vector.fetch("expect") == "ALGORITHM_UNSUPPORTED"
        assert_raises(ArgumentError) { M::InMemoryCryptoProvider.send(:from_dek, vector.fetch("algorithm"), ManagedTest.vector_dek) }
        next
      end

      provider = M::InMemoryCryptoProvider.send(:from_dek, vector.fetch("algorithm"), ManagedTest.vector_dek)
      aad = [vector.fetch("aad").to_s].pack("H*")

      assert_raises(EXPECTED.fetch(vector.fetch("expect"))) { provider.decrypt(vector.fetch("value"), aad) }
    ensure
      provider&.close
    end
  end
end
