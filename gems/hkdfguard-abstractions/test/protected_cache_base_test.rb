# frozen_string_literal: true

require_relative "test_helper"

class ProtectedCacheBaseTest < Minitest::Test
  Base = HkdfGuard::Abstractions::ProtectedCacheBase

  # The smallest cache: store puts a value in, and optional hooks for population and eviction.
  class TestCache < Base
    attr_accessor :populate, :evict

    def store(name, plaintext) = data_store(name, encrypt_entry(name, plaintext))
    def add(name, plaintext) = data_add(name, encrypt_entry(name, plaintext))
    def entry(name) = data_fetch(name)
    def replace(name, entry, expected) = data_replace(name, entry, expected)
    def remove(name, expected = nil) = data_remove(name, expected)
    def size = data_size
    def re_encrypt_all = re_encrypt_under_current_key
    def registered?(version) = key_version_registered?(version)

    protected

    def try_populate(name)
      return super if populate.nil?

      populate.call(self, name)
    end

    def try_evict_retired(name, entry)
      return super if evict.nil?

      evict.call(self, name, entry)
    end
  end

  def setup
    @ring = HkdfGuardTest::FakeKeyRing.new([1])
    @cache = TestCache.new(@ring)
  end

  def test_aad_is_prefix_and_ascii_upcased_name
    assert_equal "HkdfGuard.Cache:DB:PASSWORD-é".b, Base.aad_for("db:Password-é")
    assert_raises(ArgumentError) { Base.aad_for(nil) }
    assert_raises(ArgumentError) { Base.aad_for("\xFF".b) }
  end

  def test_requires_a_key_ring
    assert_raises(ArgumentError) { Base.new(nil) }
  end

  def test_store_and_decrypt_text_and_bytes
    plaintext = +"s3cret"
    @cache.store("Name", plaintext)

    assert_equal "\0" * 6, plaintext
    assert_equal "s3cret", @cache.decrypt("NAME")
    assert_equal Encoding::UTF_8, @cache.decrypt("name").encoding
    buffer = @cache.decrypt_bytes("name")

    assert_equal "s3cret", buffer.read
    assert_equal 8, @cache.max_decrypted_length("NaMe")
    assert_inspect_hides @cache, "name"
  ensure
    buffer&.close
  end

  def test_a_miss_is_nil
    assert_nil @cache.decrypt("missing")
    assert_nil @cache.decrypt_bytes("missing")
    assert_nil @cache.max_decrypted_length("missing")
  end

  def test_names_fold_ascii_case_only
    @cache.store("café", +"lower")
    @cache.store("CAFÉ", +"upper")

    assert_equal "lower", @cache.decrypt("CAFé")
    assert_equal "upper", @cache.decrypt("cafÉ")
    assert_equal 2, @cache.size
    @cache.store("x".encode("UTF-16LE"), +"wide")

    assert_equal "wide", @cache.decrypt("X")
  end

  def test_entries_are_bound_to_their_names
    @cache.store("a", +"one")
    @cache.store("b", +"two")
    @cache.replace("a", @cache.entry("b"), @cache.entry("a"))

    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { @cache.decrypt("a") }
  end

  def test_empty_values_and_nil_names_are_refused
    error = assert_raises(ArgumentError) { @cache.store("e", +"") }

    assert_equal Base::EMPTY_VALUE, error.message
    assert_raises(ArgumentError) { @cache.decrypt(nil) }
  end

  def test_add_replace_and_remove
    assert @cache.add("n", +"first")
    refute @cache.add("N", +"second")
    entry = @cache.entry("n")

    refute @cache.replace("n", entry, Object.new)
    refute @cache.remove("n", Object.new)
    assert @cache.remove("n", entry)
    refute @cache.remove("n")
    @cache.store("n", +"again")

    assert @cache.remove("N")
  end

  def test_invalid_utf8_text_decrypts_with_replacement
    @cache.store("bin", +"\xFFok".b)

    assert_equal "\uFFFDok", @cache.decrypt("bin")
  end

  def test_populate_on_miss
    @cache.populate = lambda do |cache, name|
      cache.store(name, "fetched-#{name}")
      true
    end

    assert_equal "fetched-x", @cache.decrypt("x")
    @cache.populate = ->(_cache, _name) { false }

    assert_nil @cache.decrypt("y")
  end

  def test_a_retired_entry_raises_unless_the_cache_evicts_it
    @cache.store("n", +"old")
    @ring.rotate
    @ring.retire(1)

    refute @cache.registered?(1)
    assert_raises(HkdfGuard::KeyNotFoundError) { @cache.decrypt("n") }
    @cache.evict = ->(cache, name, entry) { cache.remove(name, entry) }

    assert_nil @cache.decrypt("n")
    assert_equal 0, @cache.size
  end

  def test_eviction_finds_a_live_replacement_stored_meanwhile
    @cache.store("n", +"old")
    @ring.rotate
    @ring.retire(1)
    @cache.evict = lambda do |cache, name, _entry|
      cache.store(name, +"new")
      true
    end

    assert_equal "new", @cache.decrypt("n")
    @cache.store("m", +"m")
    @ring.rotate
    @ring.retire(2)
    @cache.evict = lambda do |cache, name, entry|
      cache.remove(name, entry)
      true
    end
    @cache.populate = ->(_cache, _name) { false }

    assert_nil @cache.decrypt("m")
  end

  def test_re_encrypt_moves_older_registered_entries_to_the_current_key
    @cache.store("a", +"alpha")
    @cache.store("b", +"beta")
    @ring.rotate
    @cache.store("c", +"gamma")
    @ring.keys[0] = HkdfGuardTest::FakeKey.new
    @cache.replace("b", HkdfGuard::Abstractions::KeyTrackingValue.new(key_version: 0, value: @cache.entry("b").value),
                   @cache.entry("b"))
    @ring.keys.delete(0)

    assert_empty @cache.re_encrypt_all
    assert_equal 2, @cache.entry("a").key_version
    assert_equal 0, @cache.entry("b").key_version
    assert_equal "alpha", @cache.decrypt("a")
  end

  def test_re_encrypt_reports_each_failure_and_goes_on
    @cache.store("a", +"alpha")
    @cache.store("b", +"beta")
    @cache.replace("b", @cache.entry("a"), @cache.entry("b"))
    @ring.rotate
    failures = @cache.re_encrypt_all

    assert_equal 1, failures.size
    assert_kind_of HkdfGuard::AuthenticationTagMismatchError, failures.first
    assert_equal 2, @cache.entry("a").key_version
    assert_equal 1, @cache.entry("b").key_version
  end

  def test_re_encrypt_does_nothing_once_the_ring_is_closed
    @cache.store("a", +"alpha")
    @ring.closed = true

    assert_empty @cache.re_encrypt_all
  end

  def test_decrypt_is_traced_with_the_name_only_when_sensitive_logging_is_on
    @cache.store("n", +"v")
    HkdfGuardTest::RecordingTracerProvider.record do |provider|
      @cache.decrypt("n")
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::ROOT) { @cache.decrypt("n") }
      assert_raises(ArgumentError) { @cache.decrypt(nil) }
      spans = provider.named("hkdfguard.cache.decrypt")

      assert_equal 3, spans.size
      assert_empty spans[0].events
      assert_equal "n", spans[1].events.first.last["hkdfguard.name"]
      assert_equal(["ArgumentError"], spans[2].exceptions.map { |e| e.class.name })
    end
  end
end
