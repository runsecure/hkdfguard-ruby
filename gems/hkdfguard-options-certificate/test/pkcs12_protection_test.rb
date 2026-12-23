# frozen_string_literal: true

require_relative "test_helper"

class Pkcs12ProtectionTest < Minitest::Test
  include CertificateTest

  PROTECTION = C.const_get(:Pkcs12Protection)
  PFX = HandBuiltPfx

  def server = Certificates.server
  def problem(der) = PROTECTION.problem(der)

  def test_a_file_openssl_writes_with_a_password_is_protected
    assert_nil problem(Certificates.key_store(server, "s3cret", [Certificates.ca.certificate]))
  end

  def test_a_file_without_a_mac_protects_nothing
    der = PFX.der([PFX.key_bag(server.key), PFX.certificate_bag(server.certificate)])

    assert_equal "has no MAC, so its password protects nothing", problem(der)
  end

  def test_certificates_alone_need_no_mac
    assert_nil problem(PFX.der([PFX.nested([PFX.certificate_bag(server.certificate)])]))
  end

  # Without a MAC, anything that may be a key counts: a shrouded key bag, a bag of a kind this doesn't
  # know, or encrypted contents this can't look inside.
  def test_without_a_mac_anything_that_may_hold_a_key_protects_nothing
    a = OpenSSL::ASN1
    encrypted = a::Sequence.new([a::ObjectId.new("1.2.840.113549.1.7.6"), PFX.explicit(a::Sequence.new([]))])
    auth_safe = PFX.data(a::Sequence.new([encrypted]))

    [PFX.der([PFX.bag("1.2.840.113549.1.12.10.1.2", a::Sequence.new([]))]),
     PFX.der([PFX.nested([PFX.bag("1.2.840.113549.1.12.10.1.5", a::Sequence.new([]))])]),
     a::Sequence.new([a::Integer.new(3), auth_safe]).to_der].each do |der|
      assert_equal "has no MAC, so its password protects nothing", problem(der)
    end
  end

  def test_a_key_in_the_clear_is_found_even_nested_and_with_a_mac
    [[PFX.key_bag(server.key)], [PFX.nested([PFX.certificate_bag(server.certificate), PFX.key_bag(server.key)])]]
      .each do |bags|
      assert_equal "holds its private key unencrypted", problem(PFX.der(bags, mac: true))
    end
  end

  def test_certificates_in_the_clear_with_a_mac_are_protected_enough
    assert_nil problem(PFX.der([PFX.nested([PFX.certificate_bag(server.certificate)])], mac: true))
  end

  def test_a_structure_this_cant_read_says_so
    a = OpenSSL::ASN1

    ["not der", a::Integer.new(3).to_der,
     a::Sequence.new([a::Integer.new(3), a::Integer.new(1), a::Integer.new(2)]).to_der].each do |der|
      assert_equal "isn't a PKCS#12 structure this can check", problem(der), der.inspect
    end
  end
end
