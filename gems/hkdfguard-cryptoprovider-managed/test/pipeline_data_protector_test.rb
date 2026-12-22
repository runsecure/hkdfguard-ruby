# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class PipelineDataProtectorTest < Minitest::Test
  include ManagedTest

  def protector(algorithm = AES, version: 3, dek: nil, **)
    format = ManagedTest::TestFormatProvider.new
    return M::PipelineDataProtector.new(format, version, algorithm) if dek.nil?

    M::PipelineDataProtector.send(:with_dek, format, version, dek, algorithm, **)
  end

  def test_a_plaintext_that_cant_be_converted_is_wiped_with_or_without_logging
    [false, true].each do |logging|
      p = protector
      plaintext = "\x00\xD8sec".b.force_encoding(Encoding::UTF_16LE)
      encrypt = -> { assert_raises(ArgumentError) { p.encrypt(plaintext, "Db:Password") } }
      if logging
        HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION, &encrypt)
      else
        encrypt.call
      end

      assert_equal "\0" * 5, plaintext.b, "logging #{logging}"
      assert_equal 0, p.encryption_count
    ensure
      p&.close
    end
  end

  def test_round_trips_bound_to_the_identifier_ignoring_ascii_case
    [AES, CHACHA].each do |algorithm|
      p = protector(algorithm)
      plaintext = +"pässwörd"
      encrypted = p.encrypt(plaintext, "Db:Password")

      assert_match(/\Aenc::v3::/, encrypted)
      assert_equal "\0" * 10, plaintext.b
      assert_equal "pässwörd", p.decrypt(encrypted, "DB:PASSWORD")
      assert_equal Encoding::UTF_8, p.decrypt(encrypted, "db:password").encoding
      assert_raises(HkdfGuard::AuthenticationTagMismatchError) { p.decrypt(encrypted, "Db:Other") }
      assert_equal 11, p.max_decrypted_length(encrypted)
      assert_equal 1, p.encryption_count
    ensure
      p&.close
    end
  end

  def test_refuses_another_version
    p = protector
    other = protector(version: 4)

    error = assert_raises(HkdfGuard::KeyNotFoundError) { p.decrypt(other.encrypt(+"x", "k"), "k") }
    assert_equal "No key is registered for version 4.", error.message
  ensure
    p&.close
    other&.close
  end

  def test_requires_a_format_provider_and_a_valid_key
    assert_raises(ArgumentError) { M::PipelineDataProtector.new(nil, 1) }
    dek = HkdfGuard::SecretBuffer.new(32)

    assert_raises(ArgumentError) { protector(dek: dek) }
    assert_predicate dek, :closed?
    assert_raises(ArgumentError) { protector(dek: "k" * 32) }
    assert_raises(NoMethodError) { M::PipelineDataProtector.with_dek(ManagedTest::TestFormatProvider.new, 1, ManagedTest.dek) }
  end

  def test_delivers_the_dek_not_k_chacha
    [AES, CHACHA].each do |algorithm|
      p = protector(algorithm, dek: ManagedTest.vector_dek)
      expected = [[HkdfGuardTest.vectors.fetch("dek")].pack("H*")].pack("m0")
      io = StringIO.new
      p.write_dek(io)

      assert_equal expected, io.string
      base64 = p.key_as_base64

      assert_same base64, p.key_as_base64
      assert_equal expected, base64.read
      p.close

      assert_predicate base64, :closed?
    end
  end

  def test_write_dek_needs_an_io_and_skips_flush_when_absent
    p = protector
    assert_raises(ArgumentError) { p.write_dek(nil) }
    sink = Object.new
    def sink.write(data) = (@data = data.dup)
    p.write_dek(sink)

    assert_equal 44, sink.instance_variable_get(:@data).bytesize
  ensure
    p&.close
  end

  def test_every_use_after_close_raises
    p = protector(CHACHA)
    encrypted = p.encrypt(+"x", "k")

    assert_equal "#<HkdfGuard::CryptoProvider::Managed::PipelineDataProtector v3 ChaCha20Poly1305>", p.inspect
    p.close
    p.close

    assert_predicate p, :closed?
    assert_raises(HkdfGuard::ObjectDisposedError) { p.encrypt(+"x", "k") }
    assert_raises(HkdfGuard::ObjectDisposedError) { p.decrypt(encrypted, "k") }
    assert_raises(HkdfGuard::ObjectDisposedError) { p.key_as_base64 }
    assert_raises(HkdfGuard::ObjectDisposedError) { p.write_dek(StringIO.new) }
    assert_equal "#<HkdfGuard::CryptoProvider::Managed::PipelineDataProtector v3 ChaCha20Poly1305 closed>", p.inspect
  end

  def test_a_session_closed_underneath_refuses
    p = protector
    encrypted = p.encrypt(+"x", "k")
    p.instance_variable_get(:@session).close

    assert_raises(HkdfGuard::ObjectDisposedError) { p.encrypt(+"x", "k") }
    assert_raises(HkdfGuard::ObjectDisposedError) { p.decrypt(encrypted, "k") }
  end

  def test_encryption_stops_at_the_budget
    p = protector(dek: ManagedTest.dek, budget: M::EncryptionBudget.new(warning_threshold: 1, limit: 1))
    p.encrypt(+"x", "k")

    assert_raises(HkdfGuard::EncryptionLimitReachedError) { p.encrypt(+"y", "k") }
  ensure
    p&.close
  end

  def test_spans_and_sensitive_metadata
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      p = protector
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::DATA_PROTECTION) do
        p.decrypt(p.encrypt(+"abc", "Name"), "Name")
      end
      encrypt = provider.named("hkdfguard.data_protection.protector.encrypt").first
      decrypt = provider.named("hkdfguard.data_protection.protector.decrypt").first

      assert_equal "HkdfGuard.DataEncryptionKey", encrypt.scope
      assert_equal 3, encrypt.events.first.last["hkdfguard.plaintext_length"]
      assert_equal "Name", decrypt.events.first.last["hkdfguard.name"]
      assert_equal 53, decrypt.events.first.last["hkdfguard.encrypted_length"]
    ensure
      p&.close
    end
  end

  def test_reads_every_pipeline_value_in_the_dotnet_corpus
    corpus = HkdfGuardTest.corpus
    dek = HkdfGuard::SecretBuffer.from(corpus.fetch("dek").unpack1("m0"))
    p = protector(corpus.fetch("algorithm"), version: 42, dek: dek)
    entries = corpus.fetch("entries").select { |entry| entry.fetch("kind") == "pipeline" }

    assert_equal 15, entries.size
    entries.each do |entry|
      expected = entry["plaintext"] || entry.fetch("plaintextBase64").unpack1("m0").force_encoding("UTF-8")

      assert_equal HkdfGuard::Abstractions::ProtectedConfigurationPurpose.aad_for(entry.fetch("name")),
                   entry.fetch("aad").unpack1("m0")
      assert_equal expected, p.decrypt(entry.fetch("value"), entry.fetch("name"))
    end
  ensure
    p&.close
  end
end
