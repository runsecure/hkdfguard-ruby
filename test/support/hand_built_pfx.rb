# frozen_string_literal: true

require "openssl"

module HkdfGuardTest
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
end
