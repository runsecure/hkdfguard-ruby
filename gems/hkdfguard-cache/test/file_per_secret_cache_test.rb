# frozen_string_literal: true

require_relative "test_helper"

class FilePerSecretCacheTest < Minitest::Test
  include CacheTest
  include HkdfGuardTest::TrustedFolder
  include HkdfGuardTest::NameWithheld

  def setup
    super
    @ring = S.ring([1])
    @format = HkdfGuard::DataEncryptionKey::DefaultFormatProvider.new(max_encrypted_length: 1 << 20)
  end

  def teardown
    @ring.close
    super
  end

  def cache(trust = me, folder = @dir) = C::FilePerSecretCache.new(folder, trust, @ring, @format)
  def secret(name, plaintext, as: name) = write(as, S.protect(@ring, name, plaintext, format: @format))

  def test_a_file_decrypts_through_every_lookup
    secret("db-password", "s3cret ü")
    c = cache

    assert_equal "s3cret ü", c.decrypt("db-password")
    assert_equal "s3cret ü".b, c.decrypt_bytes("db-password").read
    assert_operator c.max_decrypted_length("db-password"), :>=, "s3cret ü".bytesize
    assert_equal @dir, c.folder_path
    assert_inspect_hides c, "db-password"
  end

  def test_twenty_random_secrets_are_only_ciphertext_on_disk_and_served_from_memory_once_loaded
    secrets = Array.new(20) { |i| ["secret-#{i}", Random.bytes(40).unpack1("H*")] }
    secrets.each do |name, value|
      secret(name, value)

      refute_includes File.read(File.join(@dir, name)), value
    end
    c = cache
    secrets.map { |name, value| Thread.new { assert_equal value, c.decrypt(name) } }.each(&:join)
    secrets.each do |name, value|
      File.delete(File.join(@dir, name))

      assert_equal value, c.decrypt(name)
    end
  end

  def test_surrounding_whitespace_is_ignored
    write("padded", "  \n#{S.protect(@ring, 'padded', 'value')}\r\n\t")

    assert_equal "value", cache.decrypt("padded")
  end

  def test_a_changed_file_is_picked_up_by_a_new_instance
    secret("name", "first")
    c = cache

    assert_equal "first", c.decrypt("name")
    secret("name", "second")

    assert_equal "first", c.decrypt("name")
    assert_equal "second", cache.decrypt("name")
  end

  def test_a_missing_secret_isnt_remembered
    c = cache

    assert_nil c.decrypt("later")
    secret("later", "found")

    assert_equal "found", c.decrypt("later")
  end

  def test_a_missing_or_empty_file_is_missing
    write("empty", "")
    write("blank", " \n ")
    c = cache

    assert_nil c.decrypt("missing")
    assert_nil c.decrypt_bytes("empty")
    assert_nil c.max_decrypted_length("blank")
  end

  def test_a_folder_removed_after_construction_reports_every_secret_missing
    folder = File.join(@dir, "sub")
    Dir.mkdir(folder, 0o700)
    c = cache(me, folder)
    Dir.rmdir(folder)

    assert_nil c.decrypt("name")
  end

  def test_a_name_that_cant_be_a_file_name_is_missing_without_reading_outside_the_folder
    secret("outside", "no")
    sub = File.join(@dir, "sub")
    Dir.mkdir(sub, 0o700)
    c = cache(me, sub)

    ["../outside", "..", ".", "a/b", "a\\b", "", ".hidden", "trailing.", "CON", "nul.txt", "Com1", "lpt9.log",
     "ünïcode", "x" * 256, "with space"].each do |name|
      assert_nil c.decrypt(name), name
    end
  end

  def test_valid_names
    assert C::FilePerSecretCache.valid_name?("a")
    assert C::FilePerSecretCache.valid_name?("A-z_0.9")
    assert C::FilePerSecretCache.valid_name?("x" * 255)
    assert C::FilePerSecretCache.valid_name?("CONSOLE")
    assert C::FilePerSecretCache.valid_name?("COM10")
    assert C::FilePerSecretCache.valid_name?("con-fig")
    refute C::FilePerSecretCache.valid_name?(nil)
    refute C::FilePerSecretCache.valid_name?(:symbol)
    refute C::FilePerSecretCache.valid_name?("prn.json")
    refute C::FilePerSecretCache.valid_name?("abc".encode("UTF-16LE"))
  end

  def test_a_file_copied_under_another_name_fails_authentication_and_isnt_kept
    secret("original", "value", as: "copy")
    c = cache
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt("copy") }
    secret("copy", "fixed")

    assert_equal "fixed", c.decrypt("copy")
  end

  # The times the folder is listed while the block runs.
  def listings(&)
    count = 0
    real = Dir.method(:children)
    Dir.stub(:children, ->(*args) { (count += 1) && real.call(*args) }, &)
    count
  end

  def test_a_settled_folder_is_listed_once_until_it_changes
    secret("present", "here", as: "Present")
    c = cache
    later = Time.now + 60
    Time.stub(:now, later) do
      assert_equal(1, listings { 5.times { |i| assert_nil c.decrypt("missing-#{i}") } })
      assert_equal(0, listings { assert_equal "here", c.decrypt("present") })
    end
    secret("missing-1", "added")

    Time.stub(:now, later) { assert_equal(1, listings { 2.times { assert_equal "added", c.decrypt("missing-1") } }) }
    File.delete(File.join(c.folder_path, "Present"))

    Time.stub(:now, later) { assert_equal(1, listings { assert_nil c.decrypt("missing-3") }) }
  end

  def test_a_folder_that_just_changed_is_listed_every_time
    secret("present", "here")
    c = cache

    assert_equal(3, listings { 3.times { assert_nil c.decrypt("missing") } })
  end

  def test_files_whose_names_differ_only_in_case_are_refused
    secret("db-password", "one")
    skip "This folder's filesystem ignores case." if File.exist?(File.join(@dir, "DB-Password"))
    secret("DB-Password", "two")
    secret("other", "v")
    c = cache

    %w[db-password DB-Password DB-PASSWORD].each do |name|
      error = assert_raises(HkdfGuard::InvalidDataError, name) { c.decrypt(name) }

      refute_match(/db-password/i, error.message)
    end
    assert_equal "v", c.decrypt("other")
    File.delete(File.join(@dir, "DB-Password"))

    assert_equal "one", c.decrypt("db-password")
  end

  # The same whatever the test folder's filesystem: its listing is given, not made.
  def test_a_listing_with_two_cases_of_a_name_is_refused
    secret("db-password", "one")
    c = cache

    Dir.stub(:children, %w[db-password DB-Password]) do
      error = assert_raises(HkdfGuard::InvalidDataError) { c.decrypt("db-password") }

      assert_match(/more than one file with this name in different cases/, error.message)
      refute_match(/db-password/i, error.message)
    end
  end

  def test_a_file_removed_between_the_listing_and_the_read_is_missing
    c = cache

    Dir.stub(:children, ["gone"]) { assert_nil c.decrypt("gone") }
  end

  def test_every_spelling_of_a_name_finds_its_file_and_shares_one_value
    secret("Db-Password", "one")
    c = cache

    # First by a spelling the folder doesn't hold, so it is found whatever the filesystem.
    assert_equal "one", c.decrypt("DB-PASSWORD")
    # Another spelling that read the file again would see the change, or nothing.
    secret("Db-Password", "two")

    assert_equal "one", c.decrypt("db-password")
    File.delete(File.join(@dir, "Db-Password"))

    assert_equal "one", c.decrypt("Db-Password")
    assert_equal 1, c.instance_variable_get(:@values).size
    assert_nil cache.decrypt("Db-Password")
  end

  def test_only_ascii_case_is_ignored
    secret("key", "value")
    c = cache

    assert_equal "value", c.decrypt("KEY")
    # The Kelvin sign lower-cases to "k", but isn't one to the binding.
    assert_nil c.decrypt("\u212Aey")
  end

  def test_a_refused_file_is_recorded_without_its_own_spelling
    skip "root owns, and so trusts, the test folder" if root?
    secret("Prod-Db-Admin", "value")
    c = cache(HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY)
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("PROD-DB-ADMIN") }

    refute_match(/prod-db-admin/i, error.full_message(highlight: false))
    # With sensitive logging on, it quotes the path opened: the file's own spelling.
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      error = assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("PROD-DB-ADMIN") }

      assert_includes error.message, "Prod-Db-Admin"
    end
  end

  def test_a_file_in_an_untrusted_location_is_refused_and_not_kept
    skip "root owns, and so trusts, the test folder" if root?
    secret("name", "value")
    c = cache(HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY)
    assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("name") }
    assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("name") }
  end

  # L12 (second review): the refusal quotes the file's path, which ends in the secret's name; the
  # populate and decrypt spans record it without the name.
  def test_a_refused_file_is_recorded_without_its_name
    skip "root owns, and so trusts, the test folder" if root?
    secret("PROD-DB-ADMIN", "value")
    c = cache(HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY)
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      error = assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("PROD-DB-ADMIN") }

      assert_includes error.message, HkdfGuard::Cache::LoggedNames::WITHHELD
      assert_name_withheld("PROD-DB-ADMIN", nil, tracer)
    end
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      error = assert_raises(HkdfGuard::UnauthorizedAccessError) { c.decrypt("PROD-DB-ADMIN") }

      assert_includes error.message, "PROD-DB-ADMIN"
    end
  end

  def test_key_versions
    secret("old", "value")
    @ring.add(2, S.key)

    assert_equal "value", cache.decrypt("old")
    write("unknown", @format.format(9, @ring.get(1).encrypt(+"value", "x")))
    assert_raises(HkdfGuard::KeyNotFoundError) { cache.decrypt("unknown") }
  end

  def test_a_file_over_the_maximum_length_is_refused
    write("huge", "x" * (C::FilePerSecretCache::MAX_FILE_LENGTH + 1))
    assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("huge") }
  end

  def test_a_file_that_isnt_a_stored_value_is_refused
    write("plain", "not encrypted")
    assert_raises(HkdfGuard::FormatError) { cache.decrypt("plain") }
    write("binary", "\xFF\xFE".b)
    assert_raises(HkdfGuard::FormatError) { cache.decrypt("binary") }
  end

  def test_a_large_value
    large = "ü" * 20_000
    secret("large", large)

    assert_equal large, cache.decrypt("large")
  end

  # The corpus' names are configuration keys ("ConnectionStrings:Orders"), which can't be file names,
  # and each value is bound to its key: written under a file name, every one fails authentication.
  def test_corpus_values_written_under_file_names_fail_authentication
    ring = S.corpus_ring
    c = C::FilePerSecretCache.new(@dir, me, ring, @format)
    S.corpus_pipeline_entries.each_with_index do |(name, value, _), i|
      refute C::FilePerSecretCache.valid_name?(name)
      write("corpus-#{i}", value)
      assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt("corpus-#{i}") }
    end
  ensure
    ring&.close
  end

  def test_telemetry
    secret("name", "value")
    c = cache
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      HkdfGuardTest::RecordingTracerProvider.record do |tracer|
        HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
          assert_equal "value", c.decrypt("name")
          assert_nil c.decrypt("missing")
          secret("other", "value", as: "bad")
          assert_raises(HkdfGuard::AuthenticationTagMismatchError) { c.decrypt("bad") }
        end
        populate = tracer.named(Names::POPULATE)

        assert_equal(%w[name missing bad], populate.map { |span| span.events.first.last["hkdfguard.name"] })
        assert_equal([0, 0, 1], populate.map { |span| span.exceptions.size })
      end
      results = meter.counters.fetch("hkdfguard.cache.operations").adds.map { |_, tags| tags["hkdfguard.result"] }

      assert_equal %w[success not_found error], results
    end
  end

  def test_constructor_validates_its_arguments
    trust = me
    assert_raises(ArgumentError) { C::FilePerSecretCache.new(nil, trust, @ring, @format) }
    assert_raises(ArgumentError) { C::FilePerSecretCache.new("", trust, @ring, @format) }
    assert_raises(ArgumentError) { C::FilePerSecretCache.new(@dir, nil, @ring, @format) }
    assert_raises(ArgumentError) { C::FilePerSecretCache.new(@dir, trust, nil, @format) }
    assert_raises(ArgumentError) { C::FilePerSecretCache.new(@dir, trust, @ring, nil) }
    error = assert_raises(HkdfGuard::FileNotFoundError) do
      C::FilePerSecretCache.new(File.join(@dir, "none"), trust, @ring, @format)
    end
    assert_equal "The secrets folder '#{@dir}/none' doesn't exist.", error.message
  end

  def test_a_relative_folder_is_made_full
    Dir.chdir(File.dirname(@dir)) do
      assert_equal @dir, C::FilePerSecretCache.new(File.basename(@dir), me, @ring, @format).folder_path
    end
  end

  def test_a_nil_name_raises
    assert_raises(ArgumentError) { cache.decrypt(nil) }
    assert_raises(ArgumentError) { cache.max_decrypted_length(nil) }
  end
end
