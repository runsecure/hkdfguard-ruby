# frozen_string_literal: true

require_relative "test_helper"
require "yaml"

class ProtectedConfigurationTest < Minitest::Test
  E = HkdfGuard::EncryptedConfiguration
  S = HkdfGuardTest::Secrets
  D = HkdfGuard::DataEncryptionKey

  def setup
    @ring = S.ring([1])
  end

  def teardown
    @ring.close
  end

  def protect(key, plaintext, ring = @ring) = S.protect(ring, key, plaintext)
  def config(source) = E::ProtectedConfiguration.new(source, @ring)

  def test_reads_every_pipeline_value_in_the_dotnet_corpus
    ring = S.corpus_ring
    S.corpus_pipeline_entries.each do |key, value, plaintext|
      c = E::ProtectedConfiguration.new({ key => value }, ring)

      assert_equal plaintext, c.decrypt(key)
      assert_equal plaintext.b, c.decrypt_bytes(key).read
      assert_operator c.max_decrypted_length(key), :>=, plaintext.bytesize
    end
  ensure
    ring&.close
  end

  def test_the_corpus_through_a_nested_document_ignoring_case
    ring = S.corpus_ring
    S.corpus_pipeline_entries.each do |key, value, plaintext|
      *sections, leaf = key.split(":")
      document = sections.reverse.reduce({ leaf => value }) { |child, section| { section => child } }
      c = E::ProtectedConfiguration.new(E::FlatConfiguration.new(document), ring)

      # Found under any spelling, as .NET's configuration finds it; bound ignoring ASCII case only.
      assert_equal plaintext, c.decrypt(key.tr("a-zA-Z", "A-Za-z"))
      if key.ascii_only?
        assert_equal plaintext, c.decrypt(key.swapcase)
      else
        assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt(key.swapcase) }
      end
    end
  ensure
    ring&.close
  end

  def test_round_trips_text_and_bytes
    c = config("ConnectionStrings:Orders" => protect("ConnectionStrings:Orders", "Server=db;Password=ü🔐"))

    assert_equal "Server=db;Password=ü🔐", c.decrypt("ConnectionStrings:Orders")
    assert_equal "Server=db;Password=ü🔐".b, c.decrypt_bytes("ConnectionStrings:Orders").read
  end

  def test_unknown_keys_and_plain_values_are_missing
    c = config("Host" => "db.example.com", "Port" => 5432, "Empty" => "")

    %w[Missing Host Port Empty].each do |key|
      assert_nil c.decrypt(key)
      assert_nil c.decrypt_bytes(key)
      assert_nil c.max_decrypted_length(key)
    end
    assert_equal "db.example.com", c["Host"]
  end

  def test_a_value_marked_protected_that_doesnt_parse_raises
    good = protect("Key", "value")
    [good[0...-1], good.sub("enc::v1::", "enc::v1::!"), "enc::v", "enc::vX::abc", "enc::v1::"].each do |damaged|
      c = config("Key" => damaged)

      assert_raises(HkdfGuard::FormatError, damaged) { c.decrypt("Key") }
      assert_raises(HkdfGuard::FormatError, damaged) { c.max_decrypted_length("Key") }
    end
  end

  def test_with_a_format_provider_that_marks_nothing_a_value_that_doesnt_parse_is_missing
    format = Class.new(D::DefaultFormatProvider) { def format_marker?(_value) = false }.new
    ring = D::KeyRing.new(format)
    ring.add(1, S.key)

    assert_nil E::ProtectedConfiguration.new({ "Key" => "enc::v1::cut" }, ring).decrypt("Key")
  ensure
    ring&.close
  end

  def test_a_value_that_doesnt_authenticate_raises
    value = protect("Key", "value")
    tampered = value.sub(/.(?==*\z)/) { |c| c == "A" ? "B" : "A" }
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { config("Key" => tampered).decrypt("Key") }
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { config("Other" => value).decrypt("Other") }
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { config("Other" => value).decrypt_bytes("Other") }
  end

  def test_keys_that_only_ascii_case_differs_in_share_a_value_others_dont
    c = config("Café:Key" => protect("CAFé:KEY", "value"), "café:x" => protect("CAFÉ:X", "value"))

    assert_equal "value", c.decrypt("Café:Key")
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt("café:x") }
  end

  def test_a_ring_without_the_key_or_a_new_key_reads_nothing
    value = protect("Key", "value")
    other = S.ring([1])
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) do
      E::ProtectedConfiguration.new({ "Key" => value }, other).decrypt("Key")
    end
    empty = D::KeyRing.new
    assert_raises(HkdfGuard::KeyNotFoundError) { E::ProtectedConfiguration.new({ "Key" => value }, empty).decrypt("Key") }
  ensure
    other&.close
    empty&.close
  end

  def test_every_other_call_passes_through_to_the_source
    source = { "A" => "1" }
    c = config(source)
    c["B"] = "2"

    assert_equal({ "A" => "1", "B" => "2" }, source)
    assert_equal %w[A B], c.keys
    assert_same source, c.source
    assert_same @ring, c.key_ring
    assert_kind_of HkdfGuard::Abstractions::ProtectedReadOnlyCache, c
    assert_equal "#<HkdfGuard::EncryptedConfiguration::ProtectedConfiguration Hash>", c.inspect
  end

  def test_a_reloaded_source_takes_effect_at_once
    source = { "Key" => protect("Key", "first") }
    c = config(source)

    assert_equal "first", c.decrypt("Key")
    source["Key"] = protect("Key", "second")

    assert_equal "second", c.decrypt("Key")
  end

  def test_env_as_a_source
    ENV["HKDFGUARD_TEST_PROTECTED"] = protect("HKDFGUARD_TEST_PROTECTED", "from env")

    assert_equal "from env", config(ENV).decrypt("HKDFGUARD_TEST_PROTECTED")
  ensure
    ENV.delete("HKDFGUARD_TEST_PROTECTED")
  end

  def test_arguments
    assert_raises(ArgumentError) { E::ProtectedConfiguration.new(Object.new, @ring) }
    assert_raises(ArgumentError) { E::ProtectedConfiguration.new({}, Object.new) }
    assert_raises(ArgumentError) { config({}).decrypt(nil) }
  end

  def test_telemetry
    c = config("Key" => protect("Key", "value"))
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::ENCRYPTED_CONFIGURATION) do
        assert_equal "value", c.decrypt("Key")
        assert_raises(HkdfGuard::AuthenticationTagMismatchError) { config("Other" => protect("Key", "v")).decrypt("Other") }
      end
      spans = tracer.named(HkdfGuard::Diagnostics::ActivityNames::EncryptedConfiguration::DECRYPT)

      assert_equal(%w[Key Other], spans.map { |span| span.events.first.last["hkdfguard.name"] })
      assert_equal([0, 1], spans.map { |span| span.exceptions.size })
    end
  end

  # End to end: a pipeline protects random secrets, each under its full configuration path, into a
  # nested YAML document beside plain settings; the application reads the document back.
  def test_end_to_end_through_a_yaml_document
    graphemes = [*"a".."z", *"A".."Z", *"0".."9", "\"", "\\", "/", "{", "}", "[", "]", ":", ",", " ", "\n", "\t",
                 "é", "ü", "ß", "Ω", "中", "✓", "€", "🔐", "🚀"]
    random = Random.new(20_261_221)
    secrets = { "ConnectionStrings:Orders" => nil, "Services:Payments:ApiKey" => nil, "Services:Mail:Password" => nil }
              .to_h { |key, _| [key, Array.new(random.rand(1..64)) { graphemes.sample(random: random) }.join] }
    document = { "Logging" => { "LogLevel" => { "Default" => "Information" } }, "AllowedHosts" => "*",
                 "Hosts" => ["a.example.com", "b.example.com"] }
    secrets.each do |key, plaintext|
      *sections, leaf = key.split(":")
      sections.reduce(document) { |node, section| node[section] ||= {} }[leaf] = protect(key, plaintext)
    end
    yaml = YAML.dump(document)

    secrets.each_value { |plaintext| refute_includes yaml, plaintext }

    c = config(E::FlatConfiguration.new(YAML.safe_load(yaml)))

    secrets.each { |key, plaintext| assert_equal plaintext, c.decrypt(key.downcase) }
    assert_equal "Information", c["logging:loglevel:default"]
    assert_equal "b.example.com", c["Hosts:1"]
    assert_nil c.decrypt("AllowedHosts")
  end
end
