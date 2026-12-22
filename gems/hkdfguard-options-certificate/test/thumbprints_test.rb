# frozen_string_literal: true

require_relative "test_helper"

class ThumbprintsTest < Minitest::Test
  include CertificateTest

  T = C::Thumbprints

  def test_a_thumbprint_is_normalized_to_upper_case_digits
    sha1 = "ab" * 20

    assert_equal sha1.upcase, T.normalize(sha1)
    assert_equal sha1.upcase, T.normalize("\u200E#{sha1.scan(/../).join(':')}\u200F")
    assert_equal sha1.upcase, T.normalize("\uFEFF#{sha1.scan(/../).join(' ')}\t")
    assert_equal ("01" * 32).upcase, T.normalize(("01" * 32).scan(/..../).join("-"))
  end

  def test_what_isnt_a_sha1_or_sha256_thumbprint_is_nil
    [nil, 42, "", "ab" * 19, "ab" * 21, "#{'ab' * 32}a", "zz" * 20, "#{'ab' * 19}a\u0661",
     "\xFF".dup.force_encoding(Encoding::UTF_8)].each { |text| assert_nil T.normalize(text), text.inspect }
  end

  def test_a_thumbprint_is_read_only_up_to_its_longest_copied_form
    padded = ("ab" * 20) + (" " * (T::MAX_LENGTH - 40))

    refute_nil T.normalize(padded)
    assert_nil T.normalize("#{padded} ")
  end

  def test_a_certificate_matches_its_sha1_or_sha256_by_length
    certificate = Certificates.server.certificate

    assert T.matches?(certificate, T.of(certificate))
    assert T.matches?(certificate, sha256(certificate).downcase)
    refute T.matches?(certificate, T.of(Certificates.client.certificate))
    assert_equal OpenSSL::Digest::SHA1.hexdigest(certificate.to_der).upcase, T.of(certificate)
  end
end
