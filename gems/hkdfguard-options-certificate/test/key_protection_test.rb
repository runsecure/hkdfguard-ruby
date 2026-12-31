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
    assert_equal "The PKCS#12 file '#{path}' isn't protected by its password: it has no MAC, so its password " \
                 "protects nothing that is checked. Export it again with a password, or leave " \
                 "File.PasswordSecretName unset and set File.AllowUnprotectedPrivateKey to accept it, " \
                 "for development only.", error.message
    loaded = loader.load(pfx_options(path, password_secret_name: nil, allow_unprotected_private_key: true))

    assert loaded.certificate.check_private_key(loaded.private_key)
  end

  def test_allowing_an_unprotected_pfx_doesnt_allow_one_a_password_is_named_for
    pfx = HandBuiltPfx
    bags = [pfx.key_bag(server.key), pfx.certificate_bag(server.certificate)]

    { "no MAC" => pfx.der(bags), "in the clear" => pfx.der(bags, mac: true) }.each do |reason, der|
      options = pfx_options(write("plain.p12", der), allow_unprotected_private_key: true)
      error = assert_raises(HkdfGuard::CryptographicError) { loader(passwords: Passwords.new("pfx" => "pw")).load(options) }
      assert_includes error.message, reason
    end
  end

  # A key encrypted under the empty password is as good as in the clear.
  def test_a_pfx_that_opens_with_no_password_gives_its_key_only_when_allowed
    path = write("empty.p12", Certificates.key_store(server, "", []))
    [false, true].each do |allowed|
      options = pfx_options(path, password_secret_name: nil, allow_unprotected_private_key: allowed)
      options.require_private_key = false
      loaded = loader.load(options)

      assert_equal server.certificate.to_der, loaded.certificate.to_der
      assert_equal allowed, loaded.private_key?
    end
  end

  def test_an_empty_password_secret_is_a_missing_password_not_the_empty_one
    path = write("empty.p12", Certificates.key_store(server, "", []))

    assert_raises(HkdfGuard::KeyNotFoundError) { loader(passwords: Passwords.new("pfx" => "")).load(pfx_options(path)) }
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
    assert_match(/\AThe PKCS#12 file '.*plain.p12' isn't protected by its password: it has no MAC/, error.message)
  end

  # Without a MAC, whoever can write the file can put other certificates in it: a password named for it
  # or not, .NET's loader refuses it too.
  def test_a_pfx_of_certificates_alone_needs_a_mac
    pfx = HandBuiltPfx
    path = write("certs.p12", pfx.der([pfx.certificate_bag(server.certificate)]))

    [nil, "pfx"].each do |name|
      options = pfx_options(path, password_secret_name: name)
      options.require_private_key = false
      error = assert_raises(HkdfGuard::CryptographicError) { loader(passwords: Passwords.new("pfx" => "pw")).load(options) }
      assert_match(/isn't protected by its password: it has no MAC/, error.message)
    end

    options = pfx_options(path, password_secret_name: nil, allow_unprotected_private_key: true)
    options.require_private_key = false

    assert_equal server.certificate.to_der, loader.load(options).certificate.to_der
  end

  def test_what_isnt_a_pkcs12_file_is_refused_before_openssl_reads_it
    options = pfx_options(write("odd.p12", "not der"), password_secret_name: nil)
    options.require_private_key = false

    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, ->(*) { flunk "OpenSSL read it" }) { loader.load(options) }
    end
    assert_match(/it isn't a PKCS#12 file\. Export it again/, error.message)
  end

  def test_a_pfx_with_its_key_in_the_clear_is_refused_even_with_a_mac
    pfx = HandBuiltPfx
    path = write("clear.p12", pfx.der([pfx.key_bag(server.key), pfx.certificate_bag(server.certificate)], mac: true))
    store = Struct.new(:certificate, :key, :ca_certs).new(server.certificate, server.key, nil)

    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, store) { loader(passwords: Passwords.new("pfx" => "pw")).load(pfx_options(path)) }
    end
    assert_match(/clear.p12' isn't protected by its password: it holds a private key in the clear/, error.message)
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

  # P-7: OpenSSL ignores the password for a key in the clear, whatever its label says.
  def test_a_plain_key_labelled_as_encrypted_is_refused_and_its_copies_wiped
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    [server.key.private_to_der, server.key.to_der, ec.private_to_der, ec.to_der, server.key.public_to_der,
     "#{server.key.private_to_der(OpenSSL::Cipher.new('aes-256-cbc'), 'pem-pass')}more", "", "0"].each do |der|
      options = pem_options(labelled_encrypted(der))
      error = nil
      wiped = recording_wipes do
        OpenSSL::PKey.stub(:read, ->(*) { flunk "OpenSSL read it" }) do
          error = assert_raises(HkdfGuard::CryptographicError) do
            loader(passwords: Passwords.new("pem" => "pem-pass")).load(options)
          end
        end
      end

      assert_match(/holds no ENCRYPTED PRIVATE KEY/, error.message)
      assert_includes wiped, der.b
      assert_includes wiped, "\n#{[der].pack('m')}".b
    end
  end

  def test_every_form_openssl_encrypts_a_key_in_is_opened
    %w[aes-256-cbc aes-128-cbc des-ede3-cbc].each do |cipher|
      der = server.key.private_to_der(OpenSSL::Cipher.new(cipher), "pem-pass")
      loaded = loader(passwords: Passwords.new("pem" => "pem-pass")).load(pem_options(labelled_encrypted(der)))

      assert loaded.certificate.check_private_key(loaded.private_key), "#{cipher} wasn't opened"
    end
  end

  # What each String wiped while the block runs held.
  def recording_wipes(&)
    wiped = []
    zero = HkdfGuard::ArrayUtility.method(:zero_memory)
    recording = lambda do |text, **options|
      wiped << text.dup if text
      zero.call(text, **options)
    end
    HkdfGuard::ArrayUtility.stub(:zero_memory, recording, &)
    wiped
  end

  def labelled_encrypted(der)
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n#{[der].pack('m')}-----END ENCRYPTED PRIVATE KEY-----\n"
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
