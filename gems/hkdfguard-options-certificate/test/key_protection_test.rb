# frozen_string_literal: true

require_relative "test_helper"
require_relative "loader_files"

# A configured password means the key on disk is encrypted: the loader refuses a key file or key store
# that holds its key in the clear, however the file is put together.
class KeyProtectionTest < Minitest::Test
  include CertificateTest
  include HkdfGuardTest::TrustedFolder
  include LoaderFiles

  def test_a_pfx_without_a_mac_is_refused_whatever_password_is_named
    pfx = HandBuiltPfx
    path = write("plain.p12", pfx.der([pfx.key_bag(server.key), pfx.certificate_bag(server.certificate)]))

    error = assert_raises(HkdfGuard::CryptographicError) do
      loader(passwords: Passwords.new("pfx" => "anything")).load(pfx_options(path))
    end
    assert_equal "The PKCS#12 file '#{path}' has no MAC, so its password protects nothing. Export it again with a " \
                 "password, or set File.AllowUnprotectedPrivateKey to accept it, for development only.", error.message
    loaded = loader.load(pfx_options(path, password_secret_name: nil, allow_unprotected_private_key: true))

    assert loaded.certificate.check_private_key(loaded.private_key)
  end

  # Some OpenSSL versions (3.0) refuse a file without a MAC when given a password, others (3.5) open
  # it: the check runs on the bytes before OpenSSL reads them, so the answer is the same on each.
  def test_a_pfx_without_a_mac_is_refused_before_openssl_reads_it
    pfx = HandBuiltPfx
    path = write("plain.p12", pfx.der([pfx.key_bag(server.key), pfx.certificate_bag(server.certificate)]))
    refuse = ->(*) { raise OpenSSL::PKCS12::PKCS12Error, "PKCS12_parse: mac verify failure" }

    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, refuse) { loader(passwords: Passwords.new("pfx" => "anything")).load(pfx_options(path)) }
    end
    assert_match(/\AThe PKCS#12 file '.*plain.p12' has no MAC, so its password protects nothing\./, error.message)
  end

  def test_a_pfx_of_certificates_alone_needs_no_mac
    pfx = HandBuiltPfx
    path = write("certs.p12", pfx.der([pfx.certificate_bag(server.certificate)]))
    options = pfx_options(path, password_secret_name: nil)
    options.require_private_key = false

    assert_equal server.certificate.to_der, loader.load(options).certificate.to_der
  end

  def test_a_structure_the_check_cant_read_is_refused_only_when_openssl_finds_a_key_in_it
    path = write("odd.p12", "not der")
    keyless = Struct.new(:certificate, :key, :ca_certs).new(server.certificate, nil, nil)
    keyed = Struct.new(:certificate, :key, :ca_certs).new(server.certificate, server.key, nil)
    options = pfx_options(path, password_secret_name: nil)
    options.require_private_key = false

    loaded = OpenSSL::PKCS12.stub(:new, keyless) { loader.load(options) }

    assert_equal server.certificate.to_der, loaded.certificate.to_der
    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, keyed) { loader.load(options) }
    end
    assert_match(/isn't a PKCS#12 structure this can check\. Export it again/, error.message)
  end

  def test_a_pfx_with_its_key_in_the_clear_is_refused_even_with_a_mac
    pfx = HandBuiltPfx
    path = write("clear.p12", pfx.der([pfx.key_bag(server.key), pfx.certificate_bag(server.certificate)], mac: true))
    store = Struct.new(:certificate, :key, :ca_certs).new(server.certificate, server.key, nil)

    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, store) { loader(passwords: Passwords.new("pfx" => "pw")).load(pfx_options(path)) }
    end
    assert_match(/\AThe PKCS#12 file '.*clear.p12' holds its private key unencrypted\. Export it again/, error.message)
  end

  def test_a_plain_key_is_refused_when_a_password_is_named
    error = assert_raises(HkdfGuard::CryptographicError) do
      loader(passwords: Passwords.new("pem" => "pem-pass")).load(pem_options(server.key_pem))
    end
    assert_match(/holds no ENCRYPTED PRIVATE KEY, but File.PasswordSecretName names a password for one/, error.message)
  end

  def test_a_plain_key_beside_the_encrypted_label_in_text_is_refused
    encrypted = server.key.private_to_pem("aes-256-cbc", "pem-pass")
    ["Comment: -----BEGIN ENCRYPTED PRIVATE KEY-----\n#{server.key_pem}", "#{encrypted}#{server.key_pem}",
     "#{server.key.private_to_pem}#{encrypted}"].each do |key|
      error = assert_raises(HkdfGuard::CryptographicError) do
        loader(passwords: Passwords.new("pem" => "pem-pass")).load(pem_options(key))
      end
      assert_match(/holds no ENCRYPTED PRIVATE KEY/, error.message)
    end
  end

  # Files OpenSSL's PEM reader reads more loosely than a label check: each holds a plain key OpenSSL
  # would open, beside an ENCRYPTED PRIVATE KEY decoy whose password is the wrong one.
  def test_a_plain_key_openssl_reads_past_the_label_check_is_refused
    decoy = Certificates.client.key.private_to_pem("aes-256-cbc", "other")
    plain = server.key.private_to_pem
    [plain.sub("PRIVATE KEY-----\n", "PRIVATE KEY----- \n") + decoy, "\uFEFF#{plain}#{decoy}",
     "#{server.key.private_to_der}\n#{decoy}"].each do |key|
      error = assert_raises(HkdfGuard::CryptographicError, key[0, 40].inspect) do
        loader(passwords: Passwords.new("pem" => "pem-pass")).load(pem_options(key.b))
      end
      assert_match(/\AThe key file '.*server.key' (holds no ENCRYPTED|can't be read: its password is wrong)/,
                   error.message)
    end
  end

  def test_only_one_encrypted_key_is_accepted
    encrypted = server.key.private_to_pem("aes-256-cbc", "pem-pass")

    error = assert_raises(HkdfGuard::CryptographicError) do
      loader(passwords: Passwords.new("pem" => "pem-pass")).load(pem_options(encrypted + encrypted))
    end
    assert_match(/holds no ENCRYPTED PRIVATE KEY/, error.message)
    ["Bag Attributes\n    localKeyID: 01\n#{encrypted}", "#{encrypted}\n\n"].each do |key|
      loaded = loader(passwords: Passwords.new("pem" => "pem-pass")).load(pem_options(key))

      assert loaded.certificate.check_private_key(loaded.private_key)
    end
  end

  def test_a_public_key_in_the_key_file_is_refused
    error = assert_raises(HkdfGuard::CryptographicError) do
      loader.load(pem_options(server.key.public_to_pem, password_secret_name: nil))
    end
    assert_match(/\AThe key in '.*server.key' is a public key: the certificate's private key is needed.\z/,
                 error.message)
  end

  def test_a_loaded_certificate_refuses_marshal
    loaded = loader.load(pem_options(server.key_pem, password_secret_name: nil))

    error = assert_raises(TypeError) { Marshal.dump(loaded) }
    assert_equal "HkdfGuard::Options::Certificate::LoadedCertificate holds secret material and can't be marshalled.",
                 error.message
  end
end
