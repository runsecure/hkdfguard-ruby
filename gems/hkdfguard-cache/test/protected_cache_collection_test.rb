# frozen_string_literal: true

require_relative "test_helper"

class ProtectedCacheCollectionTest < Minitest::Test
  include CacheTest

  def test_add_chains_and_refuses_nil
    collection = C::ProtectedCacheCollection.new
    source = FakeSource.new

    assert_same collection, collection.add(source)
    assert_equal [source], collection.sources
    assert_raises(ArgumentError) { collection.add(nil) }
  end

  def test_with_no_sources_everything_is_missing
    collection = C::ProtectedCacheCollection.new

    assert_nil collection.decrypt("x")
    assert_nil collection.decrypt_bytes("x")
    assert_nil collection.max_decrypted_length("x")
  end

  def test_the_first_source_that_has_the_name_answers
    first = FakeSource.new("a" => "from first")
    second = FakeSource.new("a" => "from second", "b" => "only second")
    collection = C::ProtectedCacheCollection.new.add(first).add(second)

    assert_equal "from first", collection.decrypt("a")
    assert_equal "only second".b, collection.decrypt_bytes("b").read
    assert_equal 11, collection.max_decrypted_length("b")
    assert_nil collection.decrypt("c")
    assert_equal %w[a b b c], first.asked
    assert_equal %w[b b c], second.asked
  end

  def test_a_source_that_raises_fails_the_lookup_and_is_recorded
    failing = FakeSource.new({}, HkdfGuard::CryptographicError.new("down"))
    later = FakeSource.new("a" => "value")
    collection = C::ProtectedCacheCollection.new.add(failing).add(later)
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      assert_raises(HkdfGuard::CryptographicError) { collection.decrypt("a") }
      assert_raises(HkdfGuard::CryptographicError) { collection.decrypt_bytes("a") }
      assert_equal([1, 1], tracer.named(Names::DECRYPT).map { |span| span.exceptions.size })
    end
    assert_empty later.asked
  end

  def test_sensitive_logging_names_the_lookup
    collection = C::ProtectedCacheCollection.new.add(FakeSource.new("a" => "value"))
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
        assert_equal "value", collection.decrypt("a")
      end
      assert_equal "a", tracer.named(Names::DECRYPT).first.events.first.last["hkdfguard.name"]
    end
  end

  def test_mixes_a_protected_cache_with_other_sources
    cache = C::ProtectedCache.new(HkdfGuardTest::FakeKeyRing.new)
    cache.add("local", +"from cache")
    collection = C::ProtectedCacheCollection.new.add(cache).add(FakeSource.new("remote" => "from source"))

    assert_equal "from cache", collection.decrypt("LOCAL")
    assert_equal "from source", collection.decrypt("remote")
  end
end
