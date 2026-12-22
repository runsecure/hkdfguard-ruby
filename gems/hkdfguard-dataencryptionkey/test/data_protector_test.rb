# frozen_string_literal: true

require_relative "test_helper"

class DataProtectorTest < Minitest::Test
  include DekTest

  def setup
    @ring = D::KeyRing.new
    @ring.add(1, DekTest.key)
  end

  def teardown
    @ring.close
  end

  # A UTF-16 String whose conversions to UTF-8 are counted and kept, to see each wiped.
  def spied(text)
    string = text.encode(Encoding::UTF_16LE)
    copies = []
    string.define_singleton_method(:encode) { |*args| super(*args).tap { copies << _1 } }
    [string, copies]
  end

  def test_a_utf16_plaintext_is_converted_once_unless_its_length_is_logged
    protector = @ring.create_protector("orders")
    plaintext, copies = spied("pässwörd")
    encrypted = protector.encrypt(plaintext)

    assert_equal 1, copies.size
    assert_equal "pässwörd", protector.decrypt(encrypted)
    plaintext, copies = spied("pässwörd")
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION) do
      protector.encrypt(plaintext)
    end

    assert_equal 3, copies.size # the protector's length, the key's length, the encryption
    assert_equal ["\0" * 10] * 3, copies.map(&:b)
  end

  def test_round_trips_under_the_current_key_and_reads_older_versions
    protector = @ring.create_protector("orders")
    old = protector.encrypt(+"one")
    @ring.add(2, DekTest.key(CHACHA))
    plaintext = +"twö"
    new = protector.encrypt(plaintext)

    assert_match(/\Aenc::v1::/, old)
    assert_match(/\Aenc::v2::/, new)
    assert_equal "\0" * 4, plaintext.b
    assert_equal "one", protector.decrypt(old)
    assert_equal "twö", protector.decrypt(new)
    assert_equal Encoding::UTF_8, protector.decrypt(new).encoding
    buffer = protector.decrypt_bytes(new)

    assert_equal "twö".b, buffer.read
    assert_equal 5, protector.max_decrypted_length(new)
  ensure
    buffer&.close
  end

  def test_values_are_bound_to_the_exact_name
    value = @ring.create_protector("orders").encrypt(+"x")

    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { @ring.create_protector("Orders").decrypt(value) }
  end

  def test_an_unknown_version_raises_key_not_found
    protector = @ring.create_protector("orders")
    value = protector.encrypt(+"x").sub("enc::v1::", "enc::v9::")

    assert_raises(HkdfGuard::KeyNotFoundError) { protector.decrypt(value) }
  end

  def test_plaintext_is_wiped_when_encrypt_fails_before_the_key
    ring = D::KeyRing.new
    plaintext = +"secret"

    assert_raises(HkdfGuard::InvalidOperationError) { ring.create_protector("p").encrypt(plaintext) }
    assert_equal "\0" * 6, plaintext
  end

  def test_names_and_inspect
    protector = @ring.create_protector("café".encode("UTF-16LE"))

    assert_equal "café", protector.name
    assert_equal '#<HkdfGuard::DataEncryptionKey::DataProtector "café">', protector.inspect
    assert_raises(NoMethodError) { D::DataProtector.new("x", @ring, D::DefaultFormatProvider.new) }
  end

  def test_spans_carry_the_name_when_sensitive
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      protector = @ring.create_protector("orders")
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION) do
        protector.decrypt(protector.encrypt(+"abc"))
      end
      encrypt = provider.named("hkdfguard.data_protection.protector.encrypt").first
      decrypt = provider.named("hkdfguard.data_protection.protector.decrypt").first

      assert_equal "orders", encrypt.events.first.last["hkdfguard.name"]
      assert_equal 3, encrypt.events.first.last["hkdfguard.plaintext_length"]
      assert_equal 53, decrypt.events.first.last["hkdfguard.encrypted_length"]
    end
  end

  def test_reads_every_protector_value_in_the_dotnet_corpus
    corpus = HkdfGuardTest.corpus
    ring = D::KeyRing.new
    dek = HkdfGuard::SecretBuffer.from(corpus.fetch("dek").unpack1("m0"))
    ring.add(1, D::DataEncryptionKey.new(M::InMemoryCryptoProvider.send(:from_dek, corpus.fetch("algorithm"), dek)))
    entries = corpus.fetch("entries").select { |entry| entry.fetch("kind") == "protector" }

    assert_equal 10, entries.size
    entries.each do |entry|
      expected = entry["plaintext"] || entry.fetch("plaintextBase64").unpack1("m0").force_encoding("UTF-8")

      assert_equal entry.fetch("name").b, entry.fetch("aad").unpack1("m0")
      assert_equal expected, ring.create_protector(entry.fetch("name")).decrypt(entry.fetch("value"))
    end
  ensure
    ring&.close
  end
end
