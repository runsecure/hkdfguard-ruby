# frozen_string_literal: true

require "test_helper"

class VaultTlsOptionsTest < Minitest::Test
  include HkdfGuardTest::TrustedFolder

  V = VaultTest::V
  Certs = VaultTest::Certs
  O = V::VaultTlsOptions

  def setup
    super
    @protector, = VaultTest.protector(O::PASSWORD_PURPOSE)
  end

  def options(**settings) = O.new(file_trust: me, **settings)
  def password(text = +"pw") = O.protect_password(@protector, text)
  def refusal(settings) = assert_raises(ArgumentError) { settings.settings }.message

  def test_empty
    assert_predicate O.new, :empty?
    assert_predicate O.new(server_certificate_pem: "", client_certificate_pem: "", client_certificate_key_pem: ""),
                     :empty?
    refute_predicate O.new(server_name: "x"), :empty?
    refute_predicate O.new(insecure_skip_verify: true), :empty?
    refute_predicate O.new(server_certificate_pem: "x"), :empty?
    refute_predicate O.new(trust_store_file: "x"), :empty?
    assert_same HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY, O.new.file_trust
    assert_equal "Unknown TLS setting 'nope'.", assert_raises(ArgumentError) { O.new(nope: 1) }.message
  end

  def test_nothing_set_is_the_default_trust
    settings = O.new.settings

    refute_predicate settings, :custom_roots?
    refute_predicate settings, :skip_verify?
    assert_nil settings.certificate
    assert_predicate settings, :frozen?
  end

  # Compiled-in CA locations a machine doesn't have are no failure: nothing is trusted then.
  def test_openssls_default_locations_need_not_exist
    saved = ENV.fetch("SSL_CERT_FILE", nil)
    ENV["SSL_CERT_FILE"] = "/set"
    File.stub(:file?, false) do
      File.stub(:directory?, false) { refute_predicate O.new.settings, :custom_roots? }
    end
    File.stub(:file?, false) do
      File.stub(:directory?, true) { refute_predicate O.new.settings, :custom_roots? }
    end
    added = []
    store = OpenSSL::X509::Store.new
    %i[add_file add_path].each { |add| store.define_singleton_method(add) { |path| added << path } }
    OpenSSL::X509::Store.stub(:new, store) do
      File.stub(:file?, true) { File.stub(:directory?, true) { O.new.settings } }
    end

    assert_equal [OpenSSL::X509::DEFAULT_CERT_FILE, OpenSSL::X509::DEFAULT_CERT_DIR], added
  ensure
    ENV["SSL_CERT_FILE"] = saved
  end

  def test_the_environment_switch_is_true_or_false
    assert_equal "allow_ca_from_environment must be true or false, not a String.",
                 refusal(O.new(allow_ca_from_environment: "false"))
  end

  def test_protect_password
    text = +"secret"
    protected_password = O.protect_password(@protector, text)

    assert_equal "\0" * 6, text
    assert_equal "secret", @protector.decrypt(protected_password)
    assert_equal "A key store password can't be empty.", assert_raises(ArgumentError) {
      O.protect_password(@protector, +"")
    }.message
    assert_raises(ArgumentError) { O.protect_password(nil, +"x") }
  end

  def test_ca_file_pem_and_directory
    file = write("ca.pem", Certs.ca.pem + Certs.other_ca.pem)

    assert_predicate options(server_certificate_file: file).settings, :custom_roots?
    assert_predicate options(server_certificate_pem: Certs.ca.pem.b).settings, :custom_roots?
    write("cas/a.pem", Certs.ca.pem)
    write("cas/b.pem", Certs.other_ca.pem)
    Dir.mkdir(File.join(@dir, "cas", "sub"))

    assert_predicate options(server_certificate_directory: File.join(@dir, "cas")).settings, :custom_roots?
  end

  def test_ca_refusals
    assert_equal "server_certificate_pem holds no PEM-encoded certificate.",
                 refusal(options(server_certificate_pem: "nothing"))
    bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"

    assert_match(/\ACould not read the CA certificate\(s\) in server_certificate_pem: /,
                 refusal(options(server_certificate_pem: bad)))
    file = write("empty.pem", "x")

    assert_equal "#{file} holds no PEM-encoded certificate.", refusal(options(server_certificate_file: file))
    missing = File.join(@dir, "missing.pem")

    assert_match(/\ACould not read #{Regexp.escape(missing)}: /, refusal(options(server_certificate_file: missing)))
    write("dir/a.pem", Certs.ca.pem)
    write("dir/z.txt", "no certificate")

    assert_match(/z.txt holds no PEM-encoded certificate.\z/,
                 refusal(options(server_certificate_directory: File.join(@dir, "dir"))))
  end

  def test_untrusted_file_is_refused
    skip "root owns, and so trusts, the test folder" if root?
    file = write("ca.pem", Certs.ca.pem)

    assert_match(/\ACould not read #{Regexp.escape(file)}: /, refusal(O.new(server_certificate_file: file)))
  end

  def test_too_large_a_file_is_refused
    file = write("big.pem", "x" * (O::MAX_PEM_BYTES + 1))

    assert_match(/larger than/, refusal(options(server_certificate_file: file)))
  end

  def test_client_pem
    settings = options(client_certificate_file: write("c.pem", Certs.client.pem),
                       client_certificate_key_file: write("k.pem", Certs.client.key_pem)).settings

    assert_equal Certs.client.certificate.to_der, settings.certificate.to_der
    assert_empty settings.chain
    settings = O.new(client_certificate_pem: Certs.client.pem,
                     client_certificate_key_pem: Certs.client.key_pem).settings

    assert_equal Certs.client.key.public_to_der, settings.key.public_to_der
  end

  def test_client_pem_refusals
    assert_equal "A client certificate and its key must be given together.",
                 refusal(O.new(client_certificate_pem: Certs.client.pem))
    assert_equal "A client certificate and its key must be given together.",
                 refusal(O.new(client_certificate_key_file: "k"))
    assert_equal "Could not read the client certificate and key: no certificate found.",
                 refusal(O.new(client_certificate_pem: "x", client_certificate_key_pem: Certs.client.key_pem))
    assert_equal "Could not read the client certificate and key: the key isn't the certificate's.",
                 refusal(O.new(client_certificate_pem: Certs.client.pem, client_certificate_key_pem: Certs.ca.key_pem))
    assert_match(/\ACould not read the client certificate and key: /,
                 refusal(O.new(client_certificate_pem: Certs.client.pem, client_certificate_key_pem: "not a key")))
    # Second-review nit: an encrypted PEM key was read with no passphrase, so OpenSSL asked for one on
    # the terminal. It is refused, pointing at the key store, which holds its password protected.
    encrypted = Certs.client.key.private_to_pem(OpenSSL::Cipher.new("aes-256-cbc"), "pw")

    assert_equal "Could not read the client certificate and key: an encrypted PEM key isn't supported. Use a " \
                 "PKCS#12 client key store (client_key_store_file) with a protected password.",
                 refusal(O.new(client_certificate_pem: Certs.client.pem, client_certificate_key_pem: encrypted))
    bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"

    assert_match(/\ACould not read the client certificate and key: /,
                 refusal(O.new(client_certificate_pem: bad, client_certificate_key_pem: Certs.client.key_pem)))
  end

  def test_trust_store
    store = write("trust.p12", Certs.key_store(Certs.client, "pw", [Certs.ca.certificate]))
    settings = options(trust_store_file: store, trust_store_password: password, password_protector: @protector).settings

    assert_predicate settings, :custom_roots?
  end

  def test_trust_store_refusals
    store = write("trust.p12", Certs.key_store(Certs.client, "pw"))

    assert_equal "The trust store #{store} holds no trusted certificate.",
                 refusal(options(trust_store_file: store, trust_store_password: password,
                                 password_protector: @protector))
    assert_equal "A trust store and PEM CA certificates can't be given together.",
                 refusal(options(trust_store_file: store, server_certificate_pem: Certs.ca.pem))
    assert_equal "The trust store #{store} needs its password, protected: VaultTlsOptions.protect_password.",
                 refusal(options(trust_store_file: store))
    assert_equal "The trust store #{store} needs its password, protected: VaultTlsOptions.protect_password.",
                 refusal(options(trust_store_file: store, trust_store_password: ""))
    assert_equal "The trust store's password needs the protector that protected it: set password_protector.",
                 refusal(options(trust_store_file: store, trust_store_password: password))
    assert_equal "The trust store's password isn't protected by password_protector: give " \
                 "VaultTlsOptions.protect_password(password_protector, password), never the password itself.",
                 refusal(options(trust_store_file: store, trust_store_password: "pw", password_protector: @protector))
    assert_match(/\ACould not read the trust store #{Regexp.escape(store)}: /,
                 refusal(options(trust_store_file: store, trust_store_password: password(+"wrong"),
                                 password_protector: @protector)))
  end

  def test_client_key_store
    store = write("client.p12", Certs.key_store(Certs.client, "pw", [Certs.ca.certificate]))
    settings = options(client_key_store_file: store, client_key_store_password: password,
                       password_protector: @protector).settings

    assert_equal Certs.client.certificate.to_der, settings.certificate.to_der
    assert_equal [Certs.ca.certificate.to_der], settings.chain.map(&:to_der)
    thumbprint = OpenSSL::Digest::SHA1.hexdigest(Certs.client.certificate.to_der).upcase.scan(/../).join(" ")
    named = options(client_key_store_file: store, client_key_store_password: password, password_protector: @protector,
                    client_key_store_thumbprint: thumbprint).settings

    assert_equal Certs.client.certificate.to_der, named.certificate.to_der
    alone = write("alone.p12", Certs.key_store(Certs.client, "pw"))

    assert_empty options(client_key_store_file: alone, client_key_store_password: password,
                         password_protector: @protector).settings.chain
  end

  def test_client_key_store_refusals
    store = write("client.p12", Certs.key_store(Certs.client, "pw"))

    assert_equal "The client key store #{store} holds no private key for the certificate abcd.",
                 refusal(options(client_key_store_file: store, client_key_store_password: password,
                                 password_protector: @protector,
                                 client_key_store_thumbprint: "abcd"))
    assert_equal "A client key store and a PEM client certificate or key can't be given together.",
                 refusal(options(client_key_store_file: store, client_certificate_pem: Certs.client.pem))
    assert_equal "A client key store and a PEM client certificate or key can't be given together.",
                 refusal(options(client_key_store_file: store, client_certificate_key_file: "k"))
    keyless = Struct.new(:key, :certificate, :ca_certs).new(nil, nil, [Certs.ca.certificate])

    OpenSSL::PKCS12.stub(:new, keyless) do
      assert_equal "The client key store #{store} holds no private key.",
                   refusal(options(client_key_store_file: store, client_key_store_password: password,
                                   password_protector: @protector))
    end
  end

  # OpenSSL is never reached: a store its password doesn't protect is refused whatever it would do.
  def test_stores_their_password_doesnt_protect_are_refused
    pfx = VaultTest::HandBuiltPfx
    no_mac = write("no-mac.p12", pfx.der([pfx.certificate_bag(Certs.ca.certificate)]))
    clear = write("clear.p12", pfx.der([pfx.nested([pfx.key_bag(Certs.client.key)])], mac: true))
    reasons = { no_mac => "it has no MAC, so its password protects nothing that is checked",
                clear => "it holds a private key in the clear (a keyBag), not encrypted under its password" }
    given = { password_protector: @protector }

    OpenSSL::PKCS12.stub(:new, ->(*) { flunk "OpenSSL opened it" }) do
      reasons.each do |store, reason|
        assert_equal "Could not read the trust store #{store}: it isn't protected by its password: #{reason}",
                     refusal(options(trust_store_file: store, trust_store_password: password, **given))
        assert_equal "Could not read the client key store #{store}: it isn't protected by its password: #{reason}",
                     refusal(options(client_key_store_file: store, client_key_store_password: password, **given))
      end
    end
  end

  def test_skip_verify_and_server_name
    logger = HkdfGuardTest::RecordingLogger.new
    settings = O.new(insecure_skip_verify: true, server_name: "vault.internal").settings(logger)

    assert_predicate settings, :skip_verify?
    assert_equal "vault.internal", settings.server_name
    assert_equal [3], logger.event_ids
  end
end
