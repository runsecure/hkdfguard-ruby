# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "hkdfguard/options/certificate"
require_relative "../../../test/support/certificates"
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

  # PKCS#12 files built by hand (RFC 7292), as OpenSSL::PKCS12.create won't write them: bags in the
  # clear, with or without a MAC, holding any key beside any certificate.
  module HandBuiltPfx
    A = OpenSSL::ASN1

    module_function

    def der(bags, mac: false)
      tail = mac ? [A::Sequence.new([A::OctetString.new("not checked")])] : []
      A::Sequence.new([A::Integer.new(3), data(A::Sequence.new([data(A::Sequence.new(bags))]))] + tail).to_der
    end

    def certificate_bag(certificate)
      value = A::Sequence.new([A::ObjectId.new("1.2.840.113549.1.9.22.1"), explicit(A::OctetString.new(certificate.to_der))])
      bag("1.2.840.113549.1.12.10.1.3", value)
    end

    def key_bag(key) = bag("1.2.840.113549.1.12.10.1.1", A.decode(key.private_to_der))
    def nested(bags) = bag("1.2.840.113549.1.12.10.1.6", A::Sequence.new(bags))
    def bag(oid, value) = A::Sequence.new([A::ObjectId.new(oid), explicit(value)])

    def data(inner)
      A::Sequence.new([A::ObjectId.new("1.2.840.113549.1.7.1"), explicit(A::OctetString.new(inner.to_der))])
    end

    def explicit(value) = A::ASN1Data.new([value], 0, :CONTEXT_SPECIFIC)
  end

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
