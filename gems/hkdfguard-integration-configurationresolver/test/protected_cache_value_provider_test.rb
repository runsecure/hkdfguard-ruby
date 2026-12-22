# frozen_string_literal: true

require "test_helper"

class ProtectedCacheValueProviderTest < Minitest::Test
  include ResolverTestSupport

  # A cache over a Hash that counts how often each name is sized and read.
  class CountingCache
    include HkdfGuard::Abstractions::ProtectedReadOnlyCache

    attr_reader :sized, :read

    def initialize(values, bound: nil, error: nil)
      @values = values
      @bound = bound
      @error = error
      @sized = Hash.new(0)
      @read = Hash.new(0)
    end

    def max_decrypted_length(name)
      @sized[name] += 1
      @values.key?(name) ? @bound || @values[name].bytesize : nil
    end

    def decrypt_bytes(name)
      @read[name] += 1
      raise @error if @error

      @values.key?(name) ? HkdfGuard::SecretBuffer.from(@values[name].b) : nil
    end
  end

  def setup
    @cache = HkdfGuard::Cache::ProtectedCache.new(HkdfGuardTest::Secrets.ring)
    @cache.add("db-password", "s3cr#{E_ACUTE}t")
    @cache.add("user", +"app")
  end

  def resolver(cache = @cache, template = "${db-password} ${user} ${missing}")
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    reader.read_keys(template)
    R::ConfigurationResolverBuilder.new.with_reader(reader).add_protected_cache(cache).build
  end

  def test_items_resolve_from_the_cache
    both("User=${user};Password=${db-password}").each do |form|
      assert_equal "User=app;Password=s3cr#{E_ACUTE}t", resolve_to_s(resolver, form)
    end
  end

  def test_a_missing_name_is_not_found
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(resolver, "x=${missing}") }

    assert_equal ["missing", R::ConfigurationKeyErrorCode::NOT_FOUND, 2], [error.key, error.error, error.source_index]
  end

  def test_a_value_that_fits_below_its_bound_resolves
    # The bound counts AEAD padding, so it is above the value's length.
    assert_operator @cache.max_decrypted_length("user"), :>=, 3
    assert_equal "app", resolve_to_s(resolver, "${user}", 3)
  end

  def test_a_value_larger_than_the_room_is_too_small_writes_nothing_and_resolve_wipes
    provider = R::ProtectedCacheValueProvider.new(@cache)
    destination = filled(8)

    assert_equal [R::ValueStatus::DESTINATION_TOO_SMALL, 0], provider.try_get_bytes("db-password", destination, 2)
    assert_equal ("#" * 8).b, destination.read
    assert_equal [R::ValueStatus::FOUND, 3], provider.try_get_bytes("user", destination, 5)
    assert_equal "#####app".b, destination.read
    assert_raises(R::DestinationTooSmallError) { resolver.resolve("ab ${db-password}", destination) }
    assert_predicate destination, :zero?
  end

  def test_empty_and_vanished_values_are_not_found
    provider = R::ProtectedCacheValueProvider.new(CountingCache.new({ "empty" => "" }))

    assert_equal [R::ValueStatus::NOT_FOUND, 0], provider.try_get_bytes("empty", filled(4), 0)
    vanishing = CountingCache.new({ "gone" => "x" })
    def vanishing.decrypt_bytes(_name) = nil

    assert_equal [R::ValueStatus::NOT_FOUND, 0],
                 R::ProtectedCacheValueProvider.new(vanishing).try_get_bytes("gone", filled(4), 0)
  end

  def test_a_cache_error_propagates_and_resolve_wipes
    failing = CountingCache.new({ "user" => "app" }, error: HkdfGuard::CryptographicError.new("tampered"))
    destination = filled(16)

    assert_raises(HkdfGuard::CryptographicError) { resolver(failing).resolve("ab ${user}", destination) }
    assert_predicate destination, :zero?
  end

  def test_string_values_only_when_allowed
    error = assert_raises(HkdfGuard::InvalidOperationError) { R::ProtectedCacheValueProvider.new(@cache).try_get_value("user") }

    assert_match(/allow_string_values/, error.message)
    allowed = R::ProtectedCacheValueProvider.new(@cache, allow_string_values: true)

    assert_predicate allowed, :allow_string_values?
    refute_predicate R::ProtectedCacheValueProvider.new(@cache), :allow_string_values?
    assert_equal [R::ValueStatus::FOUND, "s3cr#{E_ACUTE}t"], allowed.try_get_value("db-password")
    assert_equal [R::ValueStatus::NOT_FOUND, nil], allowed.try_get_value("missing")
    assert_same @cache, allowed.cache
  end

  def test_a_composite_falls_through_to_the_next_provider_for_missing_names
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    reader.read_keys("${user} ${other}")
    resolver = R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, R::ProtectedCacheValueProvider.new(@cache),
                                                DictValueProvider.new("user" => "shadowed", "other" => "from dict"))

    assert_equal "app from dict", resolve_to_s(resolver, "${user} ${other}")
  end

  def test_prefetch_sizes_each_key_once_so_resolve_reads_from_memory
    cache = CountingCache.new({ "a" => "1", "b" => "2" })
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    reader.read_keys("${a} ${b} ${a} ${missing}")
    provider = R::ProtectedCacheValueProvider.new(cache)

    assert_nil provider.prefetch(reader)
    assert_equal({ "a" => 1, "b" => 1, "missing" => 1 }, cache.sized)
    provider.prefetch(%w[b b])

    assert_equal 2, cache.sized["b"]
    assert_empty cache.read
  end

  def test_arguments_are_checked
    provider = R::ProtectedCacheValueProvider.new(@cache)

    assert_raises(ArgumentError) { R::ProtectedCacheValueProvider.new(nil) }
    assert_raises(ArgumentError) { provider.try_get_bytes(nil, filled(1), 0) }
    assert_raises(ArgumentError) { provider.prefetch("a") }
    assert_raises(ArgumentError) { provider.prefetch(nil) }
  end
end
