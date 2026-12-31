# frozen_string_literal: true

require_relative "test_helper"

class JsonSecretsFileReadOnlyCacheTest < Minitest::Test
  include HkdfGuardTest::TrustedFolder

  C = HkdfGuard::Cache
  S = HkdfGuardTest::Secrets
  Names = HkdfGuard::Diagnostics::ActivityNames::Cache

  def setup
    super
    @ring = S.ring([1])
    @format = HkdfGuard::DataEncryptionKey::DefaultFormatProvider.new(max_encrypted_length: 1 << 20)
  end

  def teardown
    @ring.close
    super
  end

  def protect(name, plaintext) = S.protect(@ring, name, plaintext, format: @format)
  def secrets(values) = JSON.generate(values.to_h { |name, plaintext| [name, protect(name, plaintext)] })
  def file(json, name = "secrets.json") = write(name, json)

  def cache(path = file(secrets("item" => "value")), trust = me, **)
    C::JsonSecretsFileReadOnlyCache.new(path, trust, @ring, @format, **)
  end

  def test_what_a_pipeline_writes_decrypts_under_the_key_it_wraps
    pipeline = HkdfGuard::CryptoProvider::Managed::PipelineDataProtector.new(@format, 7)
    path = file(JSON.generate("db-password" => pipeline.encrypt(+"s3cret", "db-password")))
    ring = HkdfGuard::DataEncryptionKey::KeyRing.new
    dek = HkdfGuard::SecretBuffer.from(pipeline.key_as_base64.read.unpack1("m0"))
    ring.add(7, S.key(HkdfGuard::Abstractions::AeadAlgorithm::AES_256_GCM, dek))

    assert_equal "s3cret", C::JsonSecretsFileReadOnlyCache.new(path, me, ring, @format).decrypt("db-password")
  ensure
    pipeline&.close
    ring&.close
  end

  def test_a_value_decrypts_through_every_lookup_under_its_name_ignoring_ascii_case
    c = cache(file(secrets("Item" => "välue")))

    assert_equal "välue", c.decrypt("item")
    assert_equal "välue".b, c.decrypt_bytes("ITEM").read
    assert_operator c.max_decrypted_length("Item"), :>=, 6
    assert_equal File.join(@dir, "secrets.json"), c.file_path
    assert_inspect_hides c, "item"
  end

  def test_the_file_is_read_once_even_by_concurrent_lookups_then_served_from_memory
    path = file(secrets("a" => "1", "b" => "2"))
    c = cache(path)
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      Array.new(8) { Thread.new { assert_equal "1", c.decrypt("a") } }.each(&:join)

      assert_equal 1, tracer.named(Names::POPULATE).size
    end
    File.delete(path)

    assert_equal "2", c.decrypt("b")
  end

  def test_a_name_the_file_doesnt_hold_or_that_cant_be_one_is_missing
    c = cache

    assert_nil c.decrypt("other")
    assert_nil c.decrypt("../item")
    assert_nil c.decrypt("ıtem") # folds onto ITEM under .NET's OrdinalIgnoreCase; not a name here
    assert_nil c.max_decrypted_length("other")
    assert_raises(ArgumentError) { c.decrypt(nil) }
  end

  def test_a_missing_file_reports_every_secret_missing_and_isnt_remembered
    path = file(secrets("item" => "value"))
    c = cache(path)
    File.rename(path, "#{path}.away")

    assert_nil c.decrypt("item")
    File.rename("#{path}.away", path)

    assert_equal "value", c.decrypt("item")
  end

  def test_a_folder_removed_after_construction_reports_every_secret_missing
    path = write("sub/secrets.json", secrets("item" => "value"))
    c = cache(path)
    FileUtils.rm_rf(File.dirname(path))

    assert_nil c.decrypt("item")
  end

  def test_a_file_that_isnt_the_secrets_object_is_refused_and_not_kept
    value = protect("item", "value")
    {
      "" => "isn't valid JSON",
      "not json" => "isn't valid JSON",
      "[\"item\"]" => "holds a StartArray, not an object of secrets",
      "\"item\"" => "holds a String, not an object of secrets",
      "1" => "holds a Number, not an object of secrets",
      "true" => "holds a True, not an object of secrets",
      "null" => "holds a Null, not an object of secrets",
      "{\"item\":1}" => "holds no value for 'item': each must be a non-empty string",
      "{\"item\":{\"a\":\"b\"}}" => "holds no value for 'item'",
      "{\"item\":null}" => "holds no value for 'item'",
      "{\"item\":\"  \"}" => "holds no value for 'item'",
      "{\"../item\":\"x\"}" => "names a secret '../item', which isn't a secret's name",
      "{\"item\":\"#{value}\",\"ITEM\":\"#{value}\"}" => "names 'ITEM' more than once",
      "{\"item\":\"#{value}\"} {}" => "isn't valid JSON",
      "{\"item\":\"#{value}\" " => "isn't valid JSON",
      "/* c */ {\"item\":\"#{value}\"}" => "isn't valid JSON",
      "{\"item\":\"#{value}\",}" => "isn't valid JSON",
      "{\"item\":NaN}" => "isn't valid JSON",
      "{\"item\":\"\xFF\"}".b => "isn't valid JSON: it isn't valid UTF-8"
    }.each do |json, problem|
      path = file(json)
      c = cache(path)
      error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
        assert_raises(HkdfGuard::InvalidDataError, json) { c.decrypt("item") }
      end

      assert_includes error.message, "The secrets file '#{path}' #{problem}"
      file(secrets("item" => "fixed"))

      assert_equal "fixed", c.decrypt("item")
    end
  end

  # P-2: a refused load is recorded on its span, so no member is named, and none of the text quoted,
  # while sensitive logging is off.
  def test_a_refused_file_names_no_member_unless_sensitive_logging_is_on
    value = protect("prod-db", "value")
    {
      "{\"prod-db\":1}" => "holds no value for a secret: each must be a non-empty string.",
      "{\"../prod-db\":\"x\"}" => "has a member whose name isn't a secret's name.",
      "{\"prod-db\":\"#{value}\",\"PROD-DB\":\"#{value}\"}" => "names a secret more than once.",
      "prod-db" => "isn't valid JSON at line 1 column 1.",
      "{\"prod-db\":\"\xFF\"}".b => "isn't valid JSON: it isn't valid UTF-8."
    }.each do |json, problem|
      path = file(json)
      error = assert_raises(HkdfGuard::InvalidDataError, json) { cache(path).decrypt("item") }

      assert_equal "The secrets file '#{path}' #{problem}", error.message
      refute_match(/prod-db/i, error.full_message(highlight: false))
    end
  end

  def test_an_empty_object_holds_no_secrets
    assert_nil cache(file("{}")).decrypt("item")
  end

  def test_a_value_moved_under_another_name_fails_the_whole_file
    json = JSON.generate("good" => protect("good", "1"), "moved" => protect("original", "2"))
    c = cache(file(json))
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt("good") }
  end

  def test_a_value_under_a_key_version_the_ring_doesnt_hold_fails_the_whole_file
    json = JSON.generate("good" => protect("good", "1"),
                         "future" => @format.format(9, @ring.get(1).encrypt(+"x", "x")))
    assert_raises(HkdfGuard::KeyNotFoundError) { cache(file(json)).decrypt("good") }
  end

  def test_a_value_that_isnt_a_stored_value_fails_the_whole_file
    assert_raises(HkdfGuard::FormatError) { cache(file(JSON.generate("item" => "plain"))).decrypt("item") }
  end

  def test_values_under_older_key_versions_still_decrypt_after_rotation
    c = cache
    @ring.add(2, S.key)

    assert_equal "value", c.decrypt("item")
  end

  def test_a_file_in_an_untrusted_location_is_refused
    skip "root owns, and so trusts, the test folder" if root?
    c = cache(file(secrets("item" => "value")), HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY)
    assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("item") }
  end

  def test_a_file_over_the_maximum_length_is_refused
    c = cache(file(secrets("item" => "value")), me, max_file_length: 10)
    assert_raises(HkdfGuard::InvalidDataError) { c.decrypt("item") }
  end

  def test_a_large_value
    large = "ü" * 50_000

    assert_equal large, cache(file(secrets("item" => large))).decrypt("item")
  end

  def test_corpus_values_are_read_under_names_that_can_be_secrets
    ring = S.corpus_ring
    entries = S.corpus_pipeline_entries.reject { |_, _, plaintext| plaintext.empty? }
    # The corpus binds each value to a configuration key; rebound under a secret's name, a value
    # fails the whole file - which is the point: names can't be swapped.
    json = JSON.generate(entries.each_with_index.to_h { |(_, value, _), i| ["corpus-#{i}", value] })
    c = C::JsonSecretsFileReadOnlyCache.new(file(json), me, ring, @format)
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt("corpus-0") }
  ensure
    ring&.close
  end

  def test_telemetry
    c = cache
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      HkdfGuardTest::RecordingTracerProvider.record do |tracer|
        HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
          assert_equal "value", c.decrypt("item")
        end
        assert_equal c.file_path, tracer.named(Names::POPULATE).first.events.first.last["hkdfguard.name"]
        assert_equal "item", tracer.named(Names::DECRYPT).first.events.first.last["hkdfguard.name"]
      end
      assert_equal(["success"], meter.counters.fetch("hkdfguard.cache.operations").adds.map do |_, t|
        t["hkdfguard.result"]
      end)
    end
  end

  def test_constructor_validates_its_arguments
    path = file("{}")
    format = @format
    assert_raises(ArgumentError) { C::JsonSecretsFileReadOnlyCache.new(nil, me, @ring, format) }
    assert_raises(ArgumentError) { C::JsonSecretsFileReadOnlyCache.new("", me, @ring, format) }
    assert_raises(ArgumentError) { C::JsonSecretsFileReadOnlyCache.new(path, nil, @ring, format) }
    assert_raises(ArgumentError) { C::JsonSecretsFileReadOnlyCache.new(path, me, nil, format) }
    assert_raises(ArgumentError) { C::JsonSecretsFileReadOnlyCache.new(path, me, @ring, nil) }
    assert_raises(ArgumentError) { C::JsonSecretsFileReadOnlyCache.new(path, me, @ring, format, max_file_length: 0) }
    error = assert_raises(HkdfGuard::FileNotFoundError) do
      C::JsonSecretsFileReadOnlyCache.new(File.join(@dir, "none.json"), me, @ring, format)
    end
    assert_equal "The secrets file '#{@dir}/none.json' doesn't exist.", error.message
    assert_raises(HkdfGuard::FileNotFoundError) { C::JsonSecretsFileReadOnlyCache.new(@dir, me, @ring, format) }
  end
end
