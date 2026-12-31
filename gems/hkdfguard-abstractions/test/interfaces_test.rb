# frozen_string_literal: true

require_relative "test_helper"

class InterfacesTest < Minitest::Test
  A = HkdfGuard::Abstractions

  REQUIRED = {
    A::CryptoProvider => [[:algorithm], [:encrypt, "", ""], [:decrypt, "", ""], [:close]],
    A::CryptoProviderFactory => [[:open_key_file, "s", "p", 1], [:create_ephemeral, 1]],
    A::DataEncryptionKey => [[:algorithm], [:encrypt, ""], [:decrypt, ""]],
    A::DataProtector => [[:encrypt, ""], [:decrypt, ""], [:decrypt_bytes, ""], [:max_decrypted_length, ""]],
    A::EncryptedFormatProvider => [[:format, 1, ""], [:parse, ""], [:max_decrypted_length, ""]],
    A::KeyRing => [[:current_version], [:current], [:get, 1]],
    A::ProtectedReadOnlyCache => [[:decrypt, "n"], [:decrypt_bytes, "n"], [:max_decrypted_length, "n"]],
    A::ProtectedCache => [[:add, "n", ""], [:add_or_update, "n", ""]],
    A::PipelineDataProtector => [[:key_version], [:encrypt, "", "id"], [:decrypt, "", "id"],
                                 [:max_decrypted_length, ""], [:key_as_base64], [:write_dek, nil], [:close]],
    A::SecretPipelineWriter => [[:protected_secrets], [:pull_secrets], [:write_protected_secret_files, "f"],
                                [:write_json_secrets, "f"], [:close]]
  }.freeze

  # L36 and decision 9: every crypto provider holds a key, whatever else it holds.
  def test_a_crypto_provider_refuses_marshal
    provider = Class.new { include A::CryptoProvider }.new

    error = assert_raises(TypeError) { Marshal.dump(provider) }
    assert_match(/holds secret material and can't be marshalled\.\z/, error.message)
  end

  def test_methods_without_a_default_must_be_defined
    REQUIRED.each do |mod, calls|
      object = Class.new { include mod }.new
      calls.each do |name, *args|
        error = assert_raises(NotImplementedError, "#{mod}##{name}") { object.public_send(name, *args) }
        assert_includes error.message, "must define #{name}"
      end
    end
  end

  def test_defaults
    provider = Class.new { include HkdfGuard::Abstractions::CryptoProvider }.new

    assert_equal 40, provider.value_length(0)
    assert_equal 2, provider.max_plaintext_length(40)
    assert_equal 44, Class.new { include HkdfGuard::Abstractions::DataEncryptionKey }.new.value_length(3)
    refute Class.new { include HkdfGuard::Abstractions::EncryptedFormatProvider }.new.format_marker?("enc::v1::x")
    factory = Class.new { include HkdfGuard::Abstractions::CryptoProviderFactory }.new

    assert_raises(HkdfGuard::PlatformNotSupportedError) { factory.create_native_ephemeral("s", 1) }
  end

  def test_key_ring_defaults
    ring = HkdfGuardTest::FakeKeyRing.new([1])

    assert_same ring.keys[1], ring.try_get(1)
    assert_nil ring.try_get(2)
    plain = Class.new do
      include HkdfGuard::Abstractions::KeyRing

      def get(_version) = raise(HkdfGuard::KeyNotFoundError, "none")
    end.new

    assert_nil(plain.add_rotation_callback { nil })
    assert_nil plain.try_get(1)
  end
end
