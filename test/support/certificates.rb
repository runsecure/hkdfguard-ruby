# frozen_string_literal: true

require "openssl"

module HkdfGuardTest
  # A test CA, and certificates it issues, made once per process.
  module Certificates
    Issued = Struct.new(:certificate, :key) do
      def pem = certificate.to_pem
      def key_pem = key.private_to_pem
    end

    module_function

    def ca = @ca ||= issue("/CN=HkdfGuard Test CA", authority: true)
    def other_ca = @other_ca ||= issue("/CN=Another CA", authority: true)

    # Issued to localhost and 127.0.0.1, for TLS servers.
    def server
      @server ||= issue("/CN=localhost", issuer: ca, names: %w[DNS:localhost IP:127.0.0.1], usage: "serverAuth")
    end

    # Issued to vault.internal only.
    def named_server
      @named_server ||= issue("/CN=vault.internal", issuer: ca, names: %w[DNS:vault.internal], usage: "serverAuth")
    end

    # Issued to localhost, but for TLS clients.
    def client_only
      @client_only ||= issue("/CN=localhost", issuer: ca, names: %w[DNS:localhost IP:127.0.0.1], usage: "clientAuth")
    end

    def client = @client ||= issue("/CN=hkdfguard-client", issuer: ca, usage: "clientAuth")

    def issue(subject, issuer: nil, authority: false, names: [], usage: nil)
      key = OpenSSL::PKey::EC.generate("prime256v1")
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = OpenSSL::BN.rand(64)
      certificate.subject = OpenSSL::X509::Name.parse(subject)
      certificate.issuer = issuer ? issuer.certificate.subject : certificate.subject
      certificate.public_key = key
      certificate.not_before = Time.now - 60
      certificate.not_after = Time.now + 3600
      extensions = OpenSSL::X509::ExtensionFactory.new
      extensions.subject_certificate = certificate
      extensions.issuer_certificate = issuer ? issuer.certificate : certificate
      constraints = authority ? "CA:TRUE" : "CA:FALSE"
      usages = authority ? "keyCertSign,cRLSign" : "digitalSignature"
      certificate.add_extension(extensions.create_extension("basicConstraints", constraints, true))
      certificate.add_extension(extensions.create_extension("keyUsage", usages, true))
      certificate.add_extension(extensions.create_extension("subjectAltName", names.join(","))) unless names.empty?
      certificate.add_extension(extensions.create_extension("extendedKeyUsage", usage)) if usage
      certificate.sign(issuer ? issuer.key : key, "SHA256")
      Issued.new(certificate, key)
    end

    # A PKCS#12 key store holding issued's certificate and key, and ca_certificates.
    def key_store(issued, password, ca_certificates = nil)
      OpenSSL::PKCS12.create(password, "test", issued.key, issued.certificate, ca_certificates).to_der
    end
  end
end
