# frozen_string_literal: true

require_relative "test_helper"

class DistinguishedNameTest < Minitest::Test
  include CertificateTest

  DN = C::DistinguishedName

  def test_a_configured_name_parses_into_its_relative_names_most_specific_first
    dn = DN.parse('CN=api.example.com, O="Contoso, Ltd" + OU=x\2C\C3\A9 ;OID.2.5.4.6=US')

    assert_equal([["2.5.4.3"], ["2.5.4.10", "2.5.4.11"], ["2.5.4.6"]], dn.rdns.map { |rdn| rdn.map(&:oid) })
    assert_equal ["Contoso, Ltd", "x,é"], dn.rdns[1].map(&:value)
    assert_equal 'CN=api.example.com, O="Contoso, Ltd" + OU="x,é", C=US', dn.to_s
    assert_equal "#<#{DN.name} #{dn}>", dn.inspect
  end

  def test_keywords_and_oids_are_read_as_windows_reads_them
    dn = DN.parse("e=a@b, st=WA, oid.0002.5=n, 1.2.3=x, street=1 Main, title=t, gn=g, i=i, sn=s, uid=u, dc=com")

    assert_equal %w[1.2.840.113549.1.9.1 2.5.4.8 2.5 1.2.3 2.5.4.9 2.5.4.12 2.5.4.42 2.5.4.43 2.5.4.4
                    0.9.2342.19200300.100.1.1 0.9.2342.19200300.100.1.25], dn.rdns.flatten.map(&:oid)
    assert_equal "E=a@b, S=WA, OID.2.5=n, OID.1.2.3=x, STREET=1 Main, T=t, G=g, I=i, SN=s, UID=u, DC=com", dn.to_s
  end

  def test_space_around_types_and_values_is_ignored_but_not_escaped_or_quoted_space
    dn = DN.parse('  CN =  a b  , O=" x ", OU=y\ ,L=')

    assert_equal ["a b", " x ", "y ", ""], dn.rdns.flatten.map(&:value)
    assert_equal 'CN=a b, O=" x ", OU="y ", L=', dn.to_s
  end

  def test_quotes_and_escapes
    dn = DN.parse('CN="say ""hi""", O="a\"b", OU=a"b, L=\\\\, C=\4')

    assert_equal ['say "hi"', 'a"b', 'a"b', "\\", "4"], dn.rdns.flatten.map(&:value)
    assert_equal 'CN="say ""hi""", O="a""b", OU="a""b", L="\", C=4', dn.to_s
  end

  def test_escaped_bytes_that_arent_utf8_are_latin1
    assert_equal "\u00E9x", DN.parse('CN=\E9x').rdns[0][0].value
    assert_equal Encoding::UTF_8, DN.parse("CN=a").rdns[0][0].value.encoding
  end

  def test_what_isnt_a_distinguished_name_is_refused
    {
      "api.example.com" => "an attribute has no '='.",
      "CN=a," => "an attribute has no '='.",
      "CN=a\\" => "it ends in an escape.",
      'CN="a' => "a quoted value has no closing quote.",
      'CN="a" b' => "text follows a quoted value.",
      "XX=a" => "'XX' isn't an attribute type.",
      "OID.1=a" => "'OID.1' isn't an attribute type.",
      "1..2=a" => "'1..2' isn't an attribute type.",
      "=a" => "'' isn't an attribute type."
    }.each do |text, reason|
      error = assert_raises(ArgumentError, text) { DN.parse(text) }
      assert_equal "Not a distinguished name: #{reason}", error.message
    end
  end

  def test_text_that_isnt_text_is_refused
    [nil, "CN=\xFF".dup.force_encoding(Encoding::UTF_8), "CN=\xFF".b].each do |text|
      error = assert_raises(ArgumentError) { DN.parse(text) }
      assert_equal "Not a distinguished name: it isn't text.", error.message
    end
    assert_equal "CN=é", DN.parse("CN=\u00E9".encode(Encoding::ISO_8859_1)).to_s
  end

  def test_a_quoted_value_may_end_its_relative_name
    dn = DN.parse('CN="a" + O="b" ; C="c"  ')

    assert_equal([%w[a b], ["c"]], dn.rdns.map { |rdn| rdn.map(&:value) })
  end

  def test_a_certificates_name_is_read_most_specific_first
    subject = OpenSSL::X509::Name.parse("/C=US/O=Contoso, Ltd/CN=API.example.com")

    assert_equal 'CN=API.example.com, O="Contoso, Ltd", C=US', DN.of(subject).to_s
  end

  def test_names_match_whole_ignoring_case_and_order_within_a_relative_name
    certificate = DN.of(OpenSSL::X509::Name.parse("/C=US/O=Contoso/CN=api.example.com"))

    assert DN.parse("cn=API.EXAMPLE.COM, o=contoso, c=us").matches?(certificate)
    refute DN.parse("CN=api, O=Contoso, C=US").matches?(certificate)
    refute DN.parse("CN=api.example.com, O=Contoso").matches?(certificate)
    refute DN.parse("CN=api.example.com, O=Contoso + OU=x, C=US").matches?(certificate)
    refute DN.parse("O=Contoso, CN=api.example.com, C=US").matches?(certificate)
    assert DN.parse("OU=b + O=a").matches?(DN.parse("O=A + OU=B"))
    refute DN.parse("O=a + O=a").matches?(DN.parse("O=a + OU=a"))
  end

  def test_only_ascii_letters_are_folded
    assert DN.parse("CN=Straße").matches?(DN.parse("CN=sTRAßE"))
    refute DN.parse("CN=strasse").matches?(DN.parse("CN=straße"))
    refute DN.parse("CN=café").matches?(DN.parse("CN=CAFÉ"))
  end

  def test_a_lookalike_letter_doesnt_fold_into_an_ascii_one
    refute DN.parse("CN=apı.example.com").matches?(DN.parse("CN=api.example.com"))
    refute DN.parse("CN=apı.example.com").matches?(DN.parse("CN=API.EXAMPLE.COM"))
  end

  def test_every_string_type_is_decoded
    types = [OpenSSL::ASN1::UTF8String.new("é"), OpenSSL::ASN1::PrintableString.new("p"),
             OpenSSL::ASN1::IA5String.new("i"), OpenSSL::ASN1::NumericString.new("1"),
             OpenSSL::ASN1::T61String.new("\xE9".b),
             OpenSSL::ASN1::BMPString.new("é".encode(Encoding::UTF_16BE).b),
             OpenSSL::ASN1::UniversalString.new("é".encode(Encoding::UTF_32BE).b)]
    sequence = OpenSSL::ASN1::Sequence.new(types.map do |value|
      OpenSSL::ASN1::Set.new([OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new("2.5.4.10"), value])])
    end)
    dn = DN.of(OpenSSL::X509::Name.new(sequence.to_der))

    assert_equal %w[é é é 1 i p é], dn.rdns.flatten.map(&:value)
  end

  def test_a_value_that_isnt_a_string_is_its_der_and_matches_only_its_der
    value = OpenSSL::ASN1::BitString.new("\x01\x02".b)
    sequence = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Set.new([OpenSSL::ASN1::Sequence.new(
      [OpenSSL::ASN1::ObjectId.new("2.5.4.3"), value]
    )])])
    dn = DN.of(OpenSSL::X509::Name.new(sequence.to_der))

    assert_equal "CN=#0303000102", dn.to_s
    assert dn.matches?(DN.of(OpenSSL::X509::Name.new(sequence.to_der)))
    refute DN.parse("CN=#0303000102").matches?(dn)
  end
end
