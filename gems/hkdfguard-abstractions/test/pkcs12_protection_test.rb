# frozen_string_literal: true

require "test_helper"
require "minitest/mock"
require_relative "../../../test/support/certificates"
require_relative "../../../test/support/hand_built_pfx"

class Pkcs12ProtectionTest < Minitest::Test
  Certs = HkdfGuardTest::Certificates
  PFX = HkdfGuardTest::HandBuiltPfx
  PROTECTION = HkdfGuard::Pkcs12Protection
  A = OpenSSL::ASN1

  NO_MAC = "it has no MAC, so its password protects nothing that is checked"
  CLEAR_KEY = "it holds a private key in the clear (a keyBag), not encrypted under its password"
  TOO_DEEP = "its bags are nested too deeply to check"
  NOT_PKCS12 = "it isn't a PKCS#12 file"

  def reason(der) = PROTECTION.unprotected(der)
  def key_bag = PFX.key_bag(Certs.client.key)
  def certificate_bag = PFX.certificate_bag(Certs.ca.certificate)
  def nested(depth, bag) = depth.times.reduce(bag) { |inner, _| PFX.nested([inner]) }

  # A definite-length element, and one of indefinite length, by hand.
  def tlv(tag, contents)
    length = contents.bytesize
    header = length < 0x80 ? [tag, length] : [tag, 0x84, *[length].pack("N").bytes]
    header.pack("C*") + contents
  end

  def indefinite(tag, contents) = [tag, 0x80].pack("C*") + contents + "\0\0".b

  # A PKCS#12 file with a MAC whose bags are carried in constructed OCTET STRINGs of small parts, as
  # NSS writes them: of indefinite length unless definite.
  def constructed(bags, definite: false)
    wrap = definite ? method(:tlv) : method(:indefinite)
    data = lambda do |inner|
      parts = inner.bytes.each_slice(50).map { |part| tlv(0x04, part.pack("C*")) }
      halves = [wrap.call(0x24, parts.take(1).join), parts.drop(1).join].join
      wrap.call(0x30, A::ObjectId.new("1.2.840.113549.1.7.1").to_der + wrap.call(0xA0, wrap.call(0x24, halves)))
    end
    safes = wrap.call(0x30, data.call(A::Sequence.new(bags).to_der))
    wrap.call(0x30, "\x02\x01\x03".b + data.call(safes) + A::Sequence.new([A::OctetString.new("mac")]).to_der)
  end

  def test_a_file_openssl_writes_with_a_password_is_protected
    assert_nil reason(Certs.key_store(Certs.client, "pw", [Certs.ca.certificate]))
  end

  def test_a_file_without_a_mac_is_refused_even_with_certificates_alone
    assert_equal NO_MAC, reason(PFX.der([certificate_bag]))
    assert_equal NO_MAC, reason(PFX.der([key_bag]))
  end

  def test_a_key_in_the_clear_is_found_however_it_is_nested
    [0, 1, 8].each do |depth|
      assert_equal CLEAR_KEY, reason(PFX.der([certificate_bag, nested(depth, key_bag)], mac: true)), depth.to_s
      assert_nil reason(PFX.der([nested(depth, certificate_bag)], mac: true)), depth.to_s
    end
    assert_equal TOO_DEEP, reason(PFX.der([nested(9, key_bag)], mac: true))
    assert_equal TOO_DEEP, reason(PFX.der([nested(9, certificate_bag)], mac: true))
  end

  def test_a_key_in_the_clear_is_found_in_constructed_octets
    [true, false].each do |definite|
      assert_equal CLEAR_KEY, reason(constructed([certificate_bag, nested(1, key_bag)], definite: definite))
      assert_nil reason(constructed([certificate_bag], definite: definite))
    end
  end

  def test_the_copy_of_constructed_octets_is_wiped
    wiped = []
    zero = HkdfGuard::ArrayUtility.method(:zero_memory)
    HkdfGuard::ArrayUtility.stub(:zero_memory, ->(copy) { zero.call(copy).tap { wiped << copy } }) do
      reason(constructed([key_bag]))
    end

    assert_equal 2, wiped.size
    assert(wiped.all? { |copy| copy.bytes.all?(&:zero?) })
  end

  def test_the_file_is_left_as_it_was
    der = PFX.der([key_bag], mac: true)
    before = der.dup
    reason(der)

    assert_equal before, der
  end

  def test_a_file_signed_with_a_key_or_of_another_version_is_refused
    signed = A::Sequence.new([A::ObjectId.new("1.2.840.113549.1.7.2"), PFX.explicit(A::Sequence.new([]))])
    file = A::Sequence.new([A::Integer.new(3), signed, A::Sequence.new([])]).to_der

    assert_equal "its contents are signed with a key, not protected by a password", reason(file)
    assert_equal "it isn't a version 3 PKCS#12 file", reason("\x30\x03\x02\x01\x02".b)
  end

  def test_contents_without_octets_hold_no_key
    empty = A::Sequence.new([A::ObjectId.new("1.2.840.113549.1.7.1")])

    assert_nil reason(A::Sequence.new([A::Integer.new(3), empty, A::Sequence.new([])]).to_der)
  end

  # Cut short anywhere, or not BER at all: an answer, never another error.
  def test_what_isnt_pkcs12_says_so
    whole = PFX.der([certificate_bag], mac: true)
    cut = [1, 2, 5, 40, whole.bytesize - 1].map { |length| whole.byteslice(0, length) }
    deep = ("\x30\x80".b * 100) + ("\0\0".b * 100)
    octets = 40.times.reduce(tlv(0x04, "x")) { |inner, _| tlv(0x24, inner) }
    data = tlv(0x30, A::ObjectId.new("1.2.840.113549.1.7.1").to_der + tlv(0xA0, octets))
    nested_octets = tlv(0x30, "\x02\x01\x03".b + data + tlv(0x30, ""))

    ["", "not der", "\x30\x00", "\x3F\x01\x00", "\x30\x85\0\0\0\0\0", "\x30\x82\x01", "\x04\x80\0\0", "\x30\x80",
     "\x30\x03\x02\x01\x03", deep, nested_octets, *cut].each do |bytes|
      assert_equal NOT_PKCS12, reason(bytes.b), bytes.inspect
    end
  end

  def test_bags_of_the_wrong_shape_are_refused
    [A::Integer.new(1), A::Sequence.new([]), A::Sequence.new([A::Integer.new(1)]),
     A::Sequence.new([A::ObjectId.new("1.2.840.113549.1.12.10.1.6")])].each do |bag|
      assert_equal NOT_PKCS12, reason(PFX.der([bag], mac: true)), bag.to_der.inspect
    end
  end

  def test_an_encrypted_private_key_is_told_from_one_in_the_clear
    key = Certs.client.key

    assert PROTECTION.encrypted_private_key?(key.private_to_der("aes-256-cbc", "pem-pass"))
    refute PROTECTION.encrypted_private_key?(key.private_to_der)
    refute PROTECTION.encrypted_private_key?(key.to_der)
  end

  def test_only_a_whole_encrypted_private_key_and_nothing_else_is_one
    whole = Certs.client.key.private_to_der("aes-256-cbc", "pem-pass")
    algorithm = A::Sequence.new([A::ObjectId.new("1.2.840.113549.1.5.13")])
    data = A::OctetString.new("x")
    shaped = ->(*members) { A::Sequence.new(members).to_der }

    assert PROTECTION.encrypted_private_key?(shaped.call(algorithm, data))
    ["", "not der", whole + "\0".b, whole.byteslice(0, whole.bytesize - 1), shaped.call(algorithm),
     shaped.call(algorithm, data, data), shaped.call(algorithm, A::Integer.new(1)),
     shaped.call(A::Sequence.new([A::Integer.new(1)]), data)].each do |der|
      refute PROTECTION.encrypted_private_key?(der.b), der.inspect
    end
  end
end
