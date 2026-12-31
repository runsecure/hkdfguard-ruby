# frozen_string_literal: true

require_relative "test_helper"
require "socket"

# A certificate whose key a real OpenSSL provider holds - a TPM's through tpm2, a token's through
# pkcs11 - loaded, signed with, and presented in a TLS handshake. Runs only on Linux, when
# HKDFGUARD_TEST_PROVIDER_CERTIFICATE names the certificate file and HKDFGUARD_TEST_PROVIDER_KEY_URI the
# key (a TSS2 PRIVATE KEY file or a pkcs11: URI); HKDFGUARD_TEST_PROVIDER names the provider, tpm2
# unless set. Both files must be this account's and writable by no one else.
class LinuxProviderIntegrationTest < Minitest::Test
  include CertificateTest

  def setup
    super
    skip "Set HKDFGUARD_TEST_PROVIDER_CERTIFICATE and HKDFGUARD_TEST_PROVIDER_KEY_URI to run" unless
      ENV["HKDFGUARD_TEST_PROVIDER_CERTIFICATE"] && ENV["HKDFGUARD_TEST_PROVIDER_KEY_URI"]
    skip "OpenSSL providers are opened on Linux only" unless C.platform == :linux
  end

  def load
    options = C::CertificateOptions.from_h(
      "Linux" => { "Provider" => ENV.fetch("HKDFGUARD_TEST_PROVIDER", "tpm2"),
                   "KeyUri" => ENV.fetch("HKDFGUARD_TEST_PROVIDER_KEY_URI"),
                   "CertificateFile" => ENV.fetch("HKDFGUARD_TEST_PROVIDER_CERTIFICATE") }
    )
    trust = HkdfGuard::SecureFile::KeyFileTrust.new(unix_user_ids: [Process.euid])
    C::CertificateOptionsLoader.new(file_trust: trust).load(options)
  end

  def test_the_providers_key_signs_as_the_certificate
    loaded = load
    signature = loaded.private_key.sign("SHA256", "challenge")

    assert loaded.certificate.public_key.verify("SHA256", signature, "challenge")
  end

  def test_the_providers_key_serves_tls
    loaded = load
    listener = TCPServer.new("127.0.0.1", 0)
    server = Thread.new do
      connection = OpenSSL::SSL::SSLServer.new(listener, loaded.configure(OpenSSL::SSL::SSLContext.new)).accept
      connection.write("served")
      connection.close
    end
    store = OpenSSL::X509::Store.new
    store.add_cert(loaded.certificate)
    client = OpenSSL::SSL::SSLSocket.new(TCPSocket.new("127.0.0.1", listener.addr[1]),
                                         OpenSSL::SSL::SSLContext.new.tap { |c| c.cert_store = store })
    client.connect

    assert_equal ["served", loaded.certificate.to_der], [client.read, client.peer_cert.to_der]
  ensure
    server&.join
    listener&.close
  end
end
