# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "hkdfguard/options/certificate"
require_relative "../../../test/support/certificates"
require_relative "../../../test/support/hand_built_pfx"
require_relative "../../../test/support/trusted_folder"

module CertificateTest
  C = HkdfGuard::Options::Certificate
  Certificates = HkdfGuardTest::Certificates

  # A password source: names to passwords, handing each out as a SecretBuffer it keeps, so a test
  # can see each was closed.
  class Passwords
    attr_reader :handed_out

    def initialize(passwords)
      @passwords = passwords
      @handed_out = []
    end

    def decrypt_bytes(name)
      password = @passwords[name] or return nil
      HkdfGuard::SecretBuffer.from(password.dup).tap { |buffer| @handed_out << buffer }
    end
  end

  HandBuiltPfx = HkdfGuardTest::HandBuiltPfx

  module_function

  # A self-signed certificate for subject (an OpenSSL::X509::Name or its "/CN=..." form), valid from
  # not_before to not_after, as a LoadedCertificate with its key unless key is false.
  def certificate(subject, not_before: Time.now - 60, not_after: Time.now + 3600, key: true)
    private_key = OpenSSL::PKey::EC.generate("prime256v1")
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = OpenSSL::BN.rand(64)
    certificate.subject = subject.is_a?(OpenSSL::X509::Name) ? subject : OpenSSL::X509::Name.parse(subject)
    certificate.issuer = certificate.subject
    certificate.public_key = private_key
    certificate.not_before = not_before
    certificate.not_after = not_after
    certificate.sign(private_key, "SHA256")
    C::LoadedCertificate.new(certificate, key ? private_key : nil)
  end

  def sha256(certificate) = OpenSSL::Digest.hexdigest("SHA256", certificate.to_der)
end
