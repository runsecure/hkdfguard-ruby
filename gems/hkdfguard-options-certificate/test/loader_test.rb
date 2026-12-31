# frozen_string_literal: true

require_relative "test_helper"
require_relative "loader_files"

class CertificateOptionsLoaderTest < Minitest::Test
  include CertificateTest
  include HkdfGuardTest::TrustedFolder
  include LoaderFiles

  NOW = Time.utc(2026, 6, 1, 12)
  DAY = 86_400

  # A store reader serving certificates, recording what it was asked for.
  def store_of(*certificates)
    @asked = []
    lambda do |source, name, location|
      @asked << [source, name, location]
      certificates
    end
  end

  def store_options(source = :windows, thumbprint: nil, require_private_key: true, **store)
    section = C::CertificateStoreOptions.new(subject: "CN=api.example.com, O=Contoso", **store)
    C::CertificateOptions.new(source => section, thumbprint: thumbprint, require_private_key: require_private_key)
  end

  def api(not_before: NOW - DAY, not_after: NOW + DAY, key: true, subject: "/O=Contoso/CN=api.example.com")
    certificate(subject, not_before: not_before, not_after: not_after, key: key)
  end

  def at_now = -> { NOW }

  # Stores

  def test_a_store_gives_the_certificate_valid_now_with_its_key_that_expires_last
    chosen = api(not_after: NOW + (3 * DAY))
    candidates = [api, chosen, api(not_after: NOW + (9 * DAY), key: false),
                  api(not_before: NOW + DAY, not_after: NOW + (9 * DAY)),
                  api(not_after: NOW + (9 * DAY), subject: "/O=Contoso/CN=other.example.com")]

    assert_same chosen, loader(store: store_of(*candidates), platform: :windows, clock: at_now).load(store_options)
    assert_equal [[:windows, "My", "LocalMachine"]], @asked
  end

  def test_a_store_without_a_key_required_gives_the_newest_valid_one
    newest = api(not_after: NOW + (9 * DAY), key: false)
    loaded = loader(store: store_of(api, newest), platform: :windows, clock: at_now)
             .load(store_options(require_private_key: false))

    assert_same newest, loaded
  end

  def test_a_stores_subject_is_compared_whole_ignoring_case
    exact = api
    store = store_of(api(subject: "/O=Contoso/CN=api.example.com.evil"), api(subject: "/CN=api.example.com"), exact)

    assert_same exact, loader(store: store, platform: :windows, clock: at_now)
      .load(store_options(subject: "cn=API.EXAMPLE.COM, o=contoso"))
  end

  def test_a_macos_keychain_is_read_as_a_store
    certificate = api
    loaded = loader(store: store_of(certificate), platform: :macos, clock: at_now)
             .load(store_options(:macos, store_location: "CurrentUser", store_name: "Root"))

    assert_same certificate, loaded
    assert_equal [[:macos, "Root", "CurrentUser"]], @asked
  end

  def test_a_store_without_a_certificate_to_give_says_why
    pinned = "AB" * 20
    {
      [store_of,
       {}] => "The LocalMachine My store holds no certificate whose subject is 'CN=api.example.com, O=Contoso'.",
      [store_of, { thumbprint: pinned, subject: nil }] => "The LocalMachine My store holds no certificate whose " \
                                                          "thumbprint is #{pinned}.",
      [store_of, { thumbprint: pinned }] => "The LocalMachine My store holds no certificate whose subject is " \
                                            "'CN=api.example.com, O=Contoso' and thumbprint #{pinned}.",
      [store_of(api(key: false), api(not_after: NOW - 1)), {}] =>
        "The LocalMachine My store's 2 certificate(s) whose subject is 'CN=api.example.com, O=Contoso' are all " \
        "expired, not yet valid, or without a private key.",
      [store_of(api(not_before: NOW + 1)), { require_private_key: false }] =>
        "The LocalMachine My store's 1 certificate(s) whose subject is 'CN=api.example.com, O=Contoso' are all " \
        "expired or not yet valid."
    }.each do |(store, options), message|
      error = assert_raises(HkdfGuard::InvalidOperationError) do
        loader(store: store, platform: :windows, clock: at_now).load(store_options(**options))
      end
      assert_equal message, error.message
    end
  end

  def test_a_store_thumbprint_chooses_that_certificate_not_the_same_subjects_latest
    pinned = api
    store = store_of(pinned, api(not_after: NOW + (9 * DAY)))

    assert_same pinned, loader(store: store, platform: :windows, clock: at_now)
      .load(store_options(thumbprint: pinned.thumbprint.downcase.scan(/../).join(":")))
    assert_same pinned, loader(store: store, platform: :windows, clock: at_now)
      .load(store_options(thumbprint: sha256(pinned.certificate), subject: nil))
  end

  def test_a_store_thumbprint_that_no_valid_certificate_has_is_refused
    expired = api(not_after: NOW - 1)

    error = assert_raises(HkdfGuard::InvalidOperationError) do
      loader(store: store_of(expired, api), platform: :windows, clock: at_now)
        .load(store_options(thumbprint: expired.thumbprint))
    end
    assert_match(/store's 1 certificate\(s\) whose subject is .* and thumbprint #{expired.thumbprint} are all/,
                 error.message)
  end

  def test_the_stores_arent_read_without_a_store_reader
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) do
      C::CertificateOptionsLoader.new(platform: :windows).load(store_options)
    end
    assert_match(/\AThe Windows certificate store can't be read by HkdfGuard for Ruby/, error.message)
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) do
      C::CertificateOptionsLoader.new(platform: :macos).load(store_options(:macos))
    end
    assert_match(/\AThe macOS keychain can't be read/, error.message)
  end

  # PKCS#12

  def test_a_pfx_is_opened_with_its_password_from_the_password_source
    passwords = Passwords.new("pfx" => "s3cret")
    loaded = loader(passwords: passwords).load(pfx_options(pfx))

    assert_equal server.certificate.to_der, loaded.certificate.to_der
    assert loaded.certificate.check_private_key(loaded.private_key)
    assert_equal [Certificates.ca.certificate.to_der], loaded.chain.map(&:to_der)
    assert_equal "CN=localhost", loaded.subject
  end

  def test_the_password_is_closed_once_the_key_is_read
    passwords = Passwords.new("pfx" => "s3cret")
    loader(passwords: passwords).load(pfx_options(pfx))

    assert_equal 1, passwords.handed_out.length
    assert_predicate passwords.handed_out.first, :closed?
  end

  def test_a_wrong_password_is_refused
    passwords = Passwords.new("pfx" => "wrong")
    path = pfx

    error = assert_raises(HkdfGuard::CryptographicError) { loader(passwords: passwords).load(pfx_options(path)) }
    expected = "The PKCS#12 file '#{path}' can't be read: its password is wrong, or it isn't a PKCS#12 file"

    assert_equal expected, error.message[0, expected.length]
    assert_predicate passwords.handed_out.first, :closed?
  end

  def test_a_missing_password_or_no_password_source_is_refused
    path = pfx
    error = assert_raises(HkdfGuard::KeyNotFoundError) { loader(passwords: Passwords.new({})).load(pfx_options(path)) }
    assert_equal "The password source holds no secret named 'pfx', or it is empty.", error.message

    error = assert_raises(HkdfGuard::InvalidOperationError) { loader.load(pfx_options(path)) }
    assert_equal "The certificate's key file has a password, but the loader was given no password source to read it " \
                 "from.", error.message
  end

  def test_an_unprotected_pfx_is_opened_when_allowed
    path = pfx(password: "")
    loaded = loader.load(pfx_options(path, password_secret_name: nil, allow_unprotected_private_key: true))

    assert_predicate loaded, :private_key?
  end

  def test_a_pfx_whose_key_is_none_of_its_certificates_is_refused
    pfx = HandBuiltPfx
    path = write("mixed.p12", pfx.der([pfx.key_bag(Certificates.client.key), pfx.certificate_bag(server.certificate)]))
    options = pfx_options(path, password_secret_name: nil, allow_unprotected_private_key: true)

    error = assert_raises(HkdfGuard::CryptographicError) { loader.load(options) }
    assert_equal "The PKCS#12 file '#{path}' holds a private key that is none of its certificates' key.", error.message
  end

  def test_a_pfx_needs_its_password_even_for_the_certificate_alone
    options = pfx_options(pfx)
    options.require_private_key = false

    assert_raises(HkdfGuard::InvalidOperationError) { loader.load(options) }
    assert_predicate loader(passwords: Passwords.new("pfx" => "s3cret")).load(options), :private_key?
  end

  def test_a_pfx_without_a_key_has_none_to_give
    store = Struct.new(:certificate, :key, :ca_certs).new(Certificates.ca.certificate, nil, nil)
    options = pfx_options(pfx)
    passwords = Passwords.new("pfx" => "pw")

    OpenSSL::PKCS12.stub(:new, store) do
      error = assert_raises(HkdfGuard::InvalidOperationError) { loader(passwords: passwords).load(options) }
      assert_equal "The certificate 'CN=HkdfGuard Test CA' has no private key.", error.message
      options.require_private_key = false

      assert_equal Certificates.ca.certificate, loader(passwords: passwords).load(options).certificate
    end
  end

  def test_a_pfx_with_only_other_certificates_gives_the_first
    store = Struct.new(:certificate, :key, :ca_certs).new(nil, nil, [Certificates.ca.certificate, server.certificate])
    loaded = OpenSSL::PKCS12.stub(:new, store) do
      loader(passwords: Passwords.new("pfx" => "pw")).load(pfx_options(pfx).tap { |o| o.require_private_key = false })
    end

    assert_equal Certificates.ca.certificate, loaded.certificate
    assert_equal [server.certificate], loaded.chain
  end

  def test_a_pfx_without_any_certificate_is_refused
    store = Struct.new(:certificate, :key, :ca_certs).new(nil, nil, nil)
    path = pfx

    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, store) { loader(passwords: Passwords.new("pfx" => "pw")).load(pfx_options(path)) }
    end
    assert_equal "The PKCS#12 file '#{path}' holds no certificate.", error.message
  end

  def test_a_legacy_pfx_is_refused_with_how_to_export_it_again
    unsupported = ->(*) { raise OpenSSL::PKCS12::PKCS12Error, "PKCS12_parse: unsupported" }

    error = assert_raises(HkdfGuard::CryptographicError) do
      OpenSSL::PKCS12.stub(:new, unsupported) { loader(passwords: Passwords.new("pfx" => "pw")).load(pfx_options(pfx)) }
    end
    assert_match(/no longer supports by default \(RC2.*-keypbe AES-256-CBC/, error.message)
  end

  # PEM

  # Every label a private key goes by, before or after the certificate, whether or not a key is wanted.
  def test_a_pem_certificate_file_that_holds_a_private_key_is_refused
    keys = [server.key.private_to_pem, server.key.private_to_pem("aes-256-cbc", "pem-pass"), server.key.to_pem, tpm_key,
            "-----BEGIN RSA PRIVATE KEY-----\ndamaged"]
    keys.flat_map { |key| [server.pem + key, "#{key}\n#{server.pem}"] }.product([true, false]) do |pem, required|
      options = pem_options(server.key.private_to_pem, password_secret_name: nil, require_private_key: required)
      write("server.pem", pem)

      error = assert_raises(HkdfGuard::CryptographicError, pem) { loader.load(options) }
      assert_equal "File.Path holds a private key. Give the certificate alone there, and the key in its own file or " \
                   "provider.", error.message
    end
  end

  def test_a_certificate_file_that_only_mentions_a_private_key_is_read
    options = pem_options(nil, password_secret_name: nil, require_private_key: false)
    write("server.pem", "PRIVATE KEY is elsewhere\n#{server.pem}-----BEGIN unfinished")

    assert_equal server.certificate.to_der, loader.load(options).certificate.to_der
  end

  def test_a_pem_certificate_with_an_encrypted_key_is_opened_with_its_password
    key = server.key.private_to_pem("aes-256-cbc", "pem-pass")
    passwords = Passwords.new("pem" => "pem-pass")
    loaded = loader(passwords: passwords).load(pem_options(key))

    assert_equal server.certificate.to_der, loaded.certificate.to_der
    assert_equal server.key.public_to_der, loaded.private_key.public_to_der
    assert_equal [Certificates.ca.certificate.to_der], loaded.chain.map(&:to_der)
    assert_predicate passwords.handed_out.first, :closed?
  end

  def test_a_wrong_pem_password_is_refused
    key = server.key.private_to_pem("aes-256-cbc", "pem-pass")

    error = assert_raises(HkdfGuard::CryptographicError) do
      loader(passwords: Passwords.new("pem" => "nope")).load(pem_options(key))
    end
    assert_match(/\AThe key file '.*server.key' can't be read: its password is wrong, or it holds no private key/,
                 error.message)
  end

  def test_a_pem_certificate_with_a_plain_key_is_opened_when_allowed
    loaded = loader.load(pem_options(server.key_pem, password_secret_name: nil))

    assert loaded.certificate.check_private_key(loaded.private_key)
  end

  def test_an_encrypted_key_without_its_password_is_refused_and_never_prompted_for
    key = server.key.private_to_pem("aes-256-cbc", "pem-pass")

    error = assert_raises(HkdfGuard::CryptographicError) { loader.load(pem_options(key, password_secret_name: nil)) }
    assert_match(/can't be read: it holds no private key/, error.message)
  end

  def test_a_key_that_isnt_the_certificates_is_refused
    error = assert_raises(HkdfGuard::CryptographicError) do
      loader.load(pem_options(Certificates.client.key_pem, password_secret_name: nil))
    end
    assert_match(/\AThe key in '.*server.key' isn't the certificate's.\z/, error.message)
  end

  def test_a_pem_certificate_alone_needs_no_key_or_password
    loaded = loader.load(pem_options(nil, password_secret_name: nil, require_private_key: false))

    refute_predicate loaded, :private_key?
    assert_equal server.certificate.to_der, loaded.certificate.to_der
  end

  def test_a_der_certificate_is_read_and_anything_else_refused
    der = write("server.der", server.certificate.to_der)
    options = C::CertificateOptions.new(require_private_key: false,
                                        file: C::CertificateFileOptions.new(path: der, format: "Pem"))

    assert_equal server.certificate.to_der, loader.load(options).certificate.to_der
    options.file.path = write("junk.pem", "not a certificate")
    error = assert_raises(HkdfGuard::CryptographicError) { loader.load(options) }
    assert_match(/\AThe file '.*junk.pem' holds no certificate/, error.message)
  end

  def test_a_file_certificate_not_valid_now_is_refused
    error = assert_raises(HkdfGuard::InvalidOperationError) do
      loader(clock: -> { Time.now + (2 * 3600) }).load(pem_options(server.key_pem, password_secret_name: nil))
    end
    nb = server.certificate.not_before.utc.strftime("%Y-%m-%d %H:%M:%SZ")
    na = server.certificate.not_after.utc.strftime("%Y-%m-%d %H:%M:%SZ")

    assert_equal "The certificate 'CN=localhost' is valid from #{nb} to #{na}, not now.", error.message
  end

  # Thumbprints

  def test_a_file_thumbprint_must_match_so_a_replaced_file_is_refused
    options = pem_options(server.key_pem, password_secret_name: nil, thumbprint: Thumbprints.of(server.certificate))

    assert_predicate loader.load(options), :private_key?
    options.thumbprint = sha256(server.certificate).scan(/../).join("-")

    assert_predicate loader.load(options), :private_key?
    options.thumbprint = Thumbprints.of(Certificates.client.certificate)
    error = assert_raises(HkdfGuard::CryptographicError) { loader.load(options) }
    assert_equal "The certificate 'CN=localhost' (thumbprint #{Thumbprints.of(server.certificate)}) isn't the one " \
                 "Thumbprint pins (#{options.thumbprint}).", error.message
  end

  Thumbprints = C::Thumbprints

  # Linux providers

  def linux_options(key_uri: nil, provider: "tpm2", require_private_key: true)
    C::CertificateOptions.new(
      require_private_key: require_private_key,
      linux: C::LinuxOpenSslProviderOptions.new(provider: provider,
                                                key_uri: key_uri || linux_path(write("tpm.key", tpm_key)),
                                                certificate_file: linux_path(write("server.pem", server.pem)))
    )
  end

  def test_a_provider_certificate_file_that_holds_a_private_key_is_refused
    [true, false].each do |required|
      options = linux_options(require_private_key: required)
      write("server.pem", server.pem + server.key.private_to_pem)

      error = assert_raises(HkdfGuard::CryptographicError) { loader(platform: :linux).load(options) }
      assert_equal "Linux.CertificateFile holds a private key. Give the certificate alone there, and the key in its " \
                   "own file or provider.", error.message
    end
  end

  # A TPM 2.0 key file as tpm2-openssl writes one, as far as the loader looks: the SEQUENCE and the key's type.
  # size, of the rest: over 127 bytes in all, the SEQUENCE's length takes the long form.
  def tpm_key_der(type = 3, size: 200)
    type = OpenSSL::ASN1::ObjectId("2.23.133.10.1.#{type}")
    OpenSSL::ASN1::Sequence([type, OpenSSL::ASN1::OctetString("x" * size)]).to_der
  end

  def tpm_key(der = tpm_key_der)
    "-----BEGIN TSS2 PRIVATE KEY-----\n#{[der].pack('m')}-----END TSS2 PRIVATE KEY-----\n"
  end

  # Loads options with key standing in for what the provider's decoder gives, no provider being loaded.
  def load_from_provider(key, options = linux_options)
    C::OpenSslProvider.stub(:ensure_loaded, nil) do
      OpenSSL::PKey.stub(:read, key) { loader(platform: :linux).load(options) }
    end
  end

  # A file's path as a Linux source names it. On Windows its drive-relative form ("/Users/..."): absolute
  # by Linux's rules, and the same file while the working directory is on that drive - so when it isn't
  # (CI's checkout is on D:, the home folder on C:), the test runs in the files' folder; TrustedFolder's
  # teardown moves back.
  def linux_path(path)
    return path unless Gem.win_platform?

    drive = path[/\A[A-Za-z]:/]
    Dir.chdir(File.dirname(path)) unless File.expand_path("/").start_with?(drive)
    path.delete_prefix(drive)
  end

  def test_a_linux_certificate_alone_is_read_from_its_file
    loaded = loader(platform: :linux).load(linux_options(require_private_key: false))

    assert_equal server.certificate.to_der, loaded.certificate.to_der
    refute_predicate loaded, :private_key?
  end

  def test_a_tpm_key_blob_is_read_through_its_providers_decoder
    key = OpenSSL::PKey.read(server.key_pem)
    blobs = [tpm_key, "a comment\n#{tpm_key}", tpm_key_der, tpm_key_der(4), tpm_key_der(5),
             tpm_key_der(size: 20)]
    blobs.each_with_index do |blob, index|
      path = linux_path(write("tpm#{index}.key", blob))

      ["", "file:"].each do |prefix|
        loaded = load_from_provider(key, linux_options(key_uri: prefix + path))

        assert loaded.certificate.check_private_key(loaded.private_key)
      end
    end
  end

  # OpenSSL would open each: a key in the clear, around File.AllowUnprotectedPrivateKey.
  def test_a_key_file_that_isnt_a_tpm_key_blob_is_refused_unread
    der = OpenSSL::PKey.read(server.key_pem).private_to_der
    # The last says its length takes four bytes, and ends there.
    [server.key_pem, der, tpm_key + server.key_pem, server.key_pem + tpm_key, tpm_key(der), "", "0", "junk",
     "\x30\x84".b].each_with_index do |contents, index|
      options = linux_options(key_uri: linux_path(write("plain#{index}.key", contents)))
      error = assert_raises(HkdfGuard::CryptographicError) { load_from_provider(->(*) { flunk "it was opened" }, options) }

      assert_equal "Linux.KeyUri names a file that isn't a TPM key blob (TSS2 PRIVATE KEY); a key in the clear " \
                   "belongs in File, with a password.", error.message
    end
  end

  def test_a_provider_key_must_sign_as_the_certificate
    other = Certificates.client.key
    impostor = OpenSSL::PKey.read(server.key_pem)
    impostor.define_singleton_method(:sign) { |digest, data| other.sign(digest, data) }

    error = assert_raises(HkdfGuard::CryptographicError) do
      load_from_provider(impostor)
    end
    assert_equal "The OpenSSL provider 'tpm2' signed with a key that isn't the certificate's.", error.message
  end

  def test_a_provider_key_that_cant_sign_is_refused_when_loaded
    locked = OpenSSL::PKey.read(server.key_pem)
    locked.define_singleton_method(:sign) { |*| raise OpenSSL::PKey::PKeyError, "the token is locked" }

    error = assert_raises(HkdfGuard::CryptographicError) do
      load_from_provider(locked)
    end
    assert_equal "The OpenSSL provider 'tpm2' holds the key Linux.KeyUri names but can't sign with it (the token " \
                 "is locked).", error.message
  end

  def test_a_linux_provider_key_is_opened_only_on_linux
    options = linux_options
    validator = C::CertificateOptionsValidator.new(platform: :linux)

    error = assert_raises(HkdfGuard::PlatformNotSupportedError) do
      loader(platform: :macos, validator: validator).load(options)
    end
    assert_equal "An OpenSSL provider key can only be opened on Linux.", error.message
  end

  def test_a_pkcs11_key_needs_its_provider
    error = assert_raises(HkdfGuard::CryptographicError) do
      C::OpenSslProvider.stub(:ensure_loaded, nil) do
        loader(platform: :linux).load(linux_options(provider: "pkcs11", key_uri: "pkcs11:token=t;object=k"))
      end
    end
    assert_match(/\AThe OpenSSL provider 'pkcs11' can't open the key Linux.KeyUri names \(/, error.message)
    refute_includes error.message, "token=t"
  end

  def test_a_provider_that_cant_be_loaded_is_named
    error = assert_raises(HkdfGuard::CryptographicError) do
      loader(platform: :linux).load(linux_options(provider: "tpm2-not-installed", key_uri: "pkcs11:object=k"))
    end
    assert_match(/\AThe OpenSSL provider 'tpm2-not-installed' can't be loaded: /, error.message)
    assert error.message.end_with?("Is it installed (for tpm2-not-installed: the tpm2-not-installed package)?")
  end

  # Options and files

  def test_invalid_options_are_refused_before_anything_is_opened
    store = store_of(api)
    error = assert_raises(HkdfGuard::Options::ValidationError) do
      loader(store: store, platform: :linux).load(store_options)
    end
    assert_equal ["The Windows certificate source can only be used on Windows; this is Linux."], error.failures
    assert_empty @asked
    assert_raises(ArgumentError) { loader.load(nil) }
  end

  def test_certificate_and_key_files_are_refused_where_others_than_the_trusted_could_have_written_them
    skip "root may write anywhere, so nothing is untrusted" if root?

    options = pem_options(server.key_pem, password_secret_name: nil)
    others = C::CertificateOptionsLoader.new
    assert_raises(HkdfGuard::UnauthorizedAccessError) { others.load(options) }

    allow_others_to_write(options.file.key_path)
    assert_raises(HkdfGuard::UnauthorizedAccessError) { loader.load(options) }
  end

  def test_a_loaded_certificate_configures_a_tls_context
    loaded = loader.load(pem_options(server.key_pem, password_secret_name: nil))
    context = OpenSSL::SSL::SSLContext.new

    assert_same context, loaded.configure(context)
    assert_equal [server.certificate.to_der, server.key.public_to_der, [Certificates.ca.certificate.to_der]],
                 [context.cert.to_der, context.key.public_to_der, context.extra_chain_cert.map(&:to_der)]
    assert_match(/\A#<#{C::LoadedCertificate} CN=localhost \h{40} with its key>\z/, loaded.inspect)
    assert_equal server.certificate.not_before, loaded.not_before
  end

  def test_a_certificate_without_its_key_cant_configure_a_tls_context
    loaded = C::LoadedCertificate.new(server.certificate)
    context = OpenSSL::SSL::SSLContext.new

    error = assert_raises(HkdfGuard::InvalidOperationError) { loaded.configure(context) }
    assert_equal "The certificate 'CN=localhost' has no private key to present.", error.message
    assert_nil C::LoadedCertificate.new(server.certificate, server.key).configure(context).extra_chain_cert
    refute_match(/with its key/, loaded.inspect)
  end
end
