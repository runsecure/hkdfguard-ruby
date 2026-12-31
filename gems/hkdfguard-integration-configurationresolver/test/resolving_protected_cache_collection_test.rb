# frozen_string_literal: true

require "test_helper"

class ResolvingProtectedCacheCollectionTest < Minitest::Test
  include ResolverTestSupport

  Collection = R::ResolvingProtectedCacheCollection
  Names = HkdfGuard::Diagnostics::ActivityNames::Cache

  # A read-only source over a Hash, counting reads, that can raise.
  class Source
    include HkdfGuard::Abstractions::ProtectedReadOnlyCache

    attr_reader :reads, :sizings

    def initialize(values = {})
      @values = values
      @reads = Hash.new(0)
      @sizings = Hash.new(0)
    end

    def self.failing(error) = new.tap { |source| source.instance_variable_set(:@error, error) }

    def []=(name, value)
      @values[name] = value
    end

    def max_decrypted_length(name)
      @sizings[name] += 1
      raise @error if @error

      @values[name]&.bytesize
    end

    def decrypt_bytes(name)
      @reads[name] += 1
      raise @error if @error

      @values.key?(name) ? HkdfGuard::SecretBuffer.from(@values[name].b) : nil
    end

    def decrypt(name) = decrypt_bytes(name)&.then { |b| b.read.force_encoding(Encoding::UTF_8).tap { b.close } }
  end

  def setup
    @ring = HkdfGuardTest::Secrets.ring
    @config = Source.new("conn" => "Server=db;Password=${db-password}", "plain" => "no items here",
                         "escaped" => "pa$${ss}word")
    @secrets = Source.new("db-password" => "s3cret", "other" => "x")
  end

  def collection(**) = Collection.new(@ring, **).add_template_source(@config).add(@secrets)

  def test_a_template_is_resolved_from_the_sources_and_cached
    collection = collection()

    assert_equal 34, collection.max_decrypted_length("conn") - (collection.max_decrypted_length("conn") - 34)
    assert_equal "Server=db;Password=s3cret", collection.decrypt("conn")
    assert_equal "Server=db;Password=s3cret", collection.decrypt_bytes("conn").read
    assert_equal 1, @config.reads["conn"]
    assert_equal 1, @secrets.reads["db-password"]
  end

  def test_a_first_decrypt_resolves_without_sizing_first
    assert_equal "Server=db;Password=s3cret", collection.decrypt("conn")
  end

  def test_the_resolved_value_is_cached_encrypted_and_later_changes_need_invalidate
    collection = collection()
    collection.decrypt("conn")
    @secrets["db-password"] = "rotated"

    assert_equal "Server=db;Password=s3cret", collection.decrypt("conn")
    assert collection.invalidate("conn")
    assert_equal "Server=db;Password=rotated", collection.decrypt("conn")
    refute collection.invalidate("never-seen")
  end

  # name in its i-th ASCII-case spelling: bit j of i upper-cases letter j.
  def spelling(name, index) = name.each_char.with_index.map { |c, j| index[j] == 1 ? c.upcase : c }.join

  def test_invalidate_forgets_every_spelling_of_the_name
    source = Source.new("conn" => "${v}", "Conn" => "${v}", "CONN" => "${v}", "conns" => "${v}", "Host" => "db",
                        "v" => "old")
    collection = Collection.new(@ring).add_template_source(source)
    %w[conn Conn CONN conns Host].each { |name| collection.decrypt(name) }
    source["v"] = "new"

    assert collection.invalidate("cOnN")
    assert_equal(%w[new new new old], %w[conn Conn CONN conns].map { |name| collection.decrypt(name) })
    assert collection.invalidate("HOST")
    refute collection.invalidate("HOST")
    assert_raises(ArgumentError) { collection.invalidate(nil) }
  end

  # Security review P-10: one value can't be cached once for every way of writing its name.
  def test_spellings_of_one_name_are_kept_up_to_a_limit_the_oldest_forgotten_first
    limit = Collection::MAX_CACHED_SPELLINGS
    source = Source.new("value" => "v")
    (0..limit).each do |i|
      source[spelling("template", i)] = "${value}"
      source[spelling("literal", i)] = "x"
    end
    collection = Collection.new(@ring).add_template_source(source)
    (0..limit).each { |i| %w[template literal].each { |name| collection.decrypt(spelling(name, i)) } }

    limit.downto(0) do |i|
      # The first was forgotten when the last was remembered.
      looked_up = i.zero? ? 2 : 1
      %w[template literal].each { |name| collection.decrypt(spelling(name, i)) }

      assert_equal looked_up, source.reads[spelling("template", i)], "template spelling #{i}"
      assert_equal looked_up, source.sizings[spelling("literal", i)], "literal spelling #{i}"
    end
  end

  def test_a_value_without_items_is_answered_by_its_source_which_is_remembered
    collection = collection()

    assert_equal "no items here", collection.decrypt("plain")
    assert_equal "x", collection.decrypt("other")
    assert_equal 1, @config.sizings["plain"]
    assert_equal 1, @config.sizings["other"]
    # The remembered source answers the bound itself.
    assert_equal 13, collection.max_decrypted_length("plain")
    assert_equal 2, @config.sizings["plain"]
    assert collection.invalidate("plain")
    collection.decrypt("plain")

    assert_equal 3, @config.sizings["plain"]
  end

  def test_a_missing_name_is_missing
    collection = collection()

    assert_nil collection.decrypt("missing")
    assert_nil collection.decrypt_bytes("missing")
    assert_nil collection.max_decrypted_length("missing")
  end

  def test_sources_are_checked_in_order_for_names_and_items
    first = Source.new("db-password" => "first")
    collection = Collection.new(@ring).add(first).add_template_source(@config).add(@secrets)

    assert_equal "Server=db;Password=first", collection.decrypt("conn")
    assert_equal "first", collection.decrypt("db-password")
  end

  def test_only_a_template_sources_values_are_resolved
    shared = Source.new("trap" => "leak ${db-password}")
    collection = collection().add(shared)

    assert_equal "leak ${db-password}", collection.decrypt("trap")
    assert_equal "Server=db;Password=${db-password}", Collection.new(@ring).add(@config).add(@secrets).decrypt("conn")
    assert_equal 0, @secrets.reads["db-password"]
    both_ways = Collection.new(@ring).add(@config).add_template_source(@config).add(@secrets)

    assert_equal "Server=db;Password=s3cret", both_ways.decrypt("conn")
  end

  def test_value_providers_supply_items_after_the_sources_and_grow_the_buffer
    long = "v" * 300
    collection = Collection.new(@ring).add_template_source(Source.new("t" => "${a}|${b}"))
                           .add(Source.new("a" => "from source"))
                           .add_value_provider(DictValueProvider.new("a" => "shadowed", "b" => long))

    assert_equal "from source|#{long}", collection.decrypt("t")
    assert_nil collection.decrypt("b")
  end

  def test_a_value_longer_than_max_resolved_length_raises
    collection = Collection.new(@ring, max_resolved_length: 10).add_template_source(Source.new("t" => "${v}"))
                           .add_value_provider(DictValueProvider.new("v" => "x" * 11))
    error = assert_raises(HkdfGuard::InvalidOperationError) { collection.decrypt("t") }

    assert_equal "The value resolves to more than max_resolved_length (10) bytes.", error.message
    exact = Collection.new(@ring, max_resolved_length: 11).add_template_source(Source.new("t" => "${v}"))
                      .add_value_provider(DictValueProvider.new("v" => "x" * 11))

    assert_equal "x" * 11, exact.decrypt("t")
  end

  def test_defaults_and_refusals
    collection = Collection.new(@ring)

    assert_instance_of R::DefaultToken, collection.token
    assert_equal 1 << 20, collection.max_resolved_length
    assert_raises(ArgumentError) { Collection.new(nil) }
    assert_raises(ArgumentError) { Collection.new(@ring, max_resolved_length: 0) }
    assert_raises(ArgumentError) { Collection.new(@ring, token: "${") }
    assert_raises(ArgumentError) { collection.add(nil) }
    assert_raises(ArgumentError) { collection.add_template_source(Object.new) }
    assert_raises(ArgumentError) { collection.add_value_provider(nil) }
    assert_raises(ArgumentError) { collection.decrypt(nil) }
    assert_raises(ArgumentError) { collection.max_decrypted_length(nil) }
    assert_raises(ArgumentError) { collection.invalidate(nil) }
  end

  # Spec pipeline-names-and-template-escapes v1, section 7.6.
  def test_an_escaped_item_reads_as_literal_text_in_a_template_source_and_verbatim_in_a_plain_one
    assert_equal "pa${ss}word", collection.decrypt("escaped")
    assert_equal "pa$${ss}word", Collection.new(@ring).add(@config).decrypt("escaped")
  end

  def test_a_token_without_an_escape_answers_a_value_without_items_as_it_is
    source = Source.new("open" => "costs $${")
    no_escape = Collection.new(@ring, token: R::ConfigurationItemTokenBase.new).add_template_source(source)

    assert_equal "costs $${", no_escape.decrypt("open")
    assert_equal "costs ${", Collection.new(@ring).add_template_source(source).decrypt("open")
  end

  def test_a_custom_token_marks_items
    token = R::ConfigurationItemTokenBase.new(start_sequence: "{{", end_sequence: "}}")
    collection = Collection.new(@ring, token: token).add_template_source(Source.new("t" => "{{other}} ${other}"))
                           .add(@secrets)

    assert_equal "x ${other}", collection.decrypt("t")
  end

  def test_a_template_naming_a_missing_value_raises_and_one_resolving_to_nothing_is_missing
    collection = Collection.new(@ring).add_template_source(Source.new("bad" => "${nope}", "empty" => "${blank}"))
                           .add_value_provider(DictValueProvider.new("blank" => ""))
    error = assert_raises(R::ConfigurationKeyError) { collection.decrypt("bad") }

    assert_equal ["nope", R::ConfigurationKeyErrorCode::NOT_FOUND], [error.key, error.error]
    assert_nil collection.decrypt("empty")
    assert_nil collection.max_decrypted_length("empty")
  end

  def test_a_source_that_raises_fails_the_lookup_and_is_recorded
    failing = Source.failing(HkdfGuard::CryptographicError.new("down"))
    collection = Collection.new(@ring).add(failing).add(@secrets)
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      assert_raises(HkdfGuard::CryptographicError) { collection.decrypt("other") }
      # The collection's span, which failed, and the resolved store's own lookup inside it.
      assert_equal [1, 0], tracer.named(Names::DECRYPT).map { |span| span.exceptions.size }.sort.reverse
    end
    assert_equal 0, @secrets.reads["other"]
    reading = Source.new("t" => "${x}")
    def reading.decrypt_bytes(_name) = raise(HkdfGuard::CryptographicError, "tampered")

    assert_raises(HkdfGuard::CryptographicError) { Collection.new(@ring).add_template_source(reading).decrypt("t") }
  end

  def test_a_template_that_vanishes_between_sizing_and_reading_is_missing
    source = Source.new("t" => "${x}")
    def source.decrypt_bytes(_name) = nil

    assert_nil Collection.new(@ring).add_template_source(source).decrypt("t")
  end

  def test_clear_forgets_everything
    collection = collection()
    collection.decrypt("conn")
    collection.decrypt("plain")
    collection.clear
    collection.decrypt("conn")
    collection.decrypt("plain")

    assert_equal [2, 2], [@config.reads["conn"], @config.sizings["plain"]]
  end

  # Invalidates the collection the first time it is asked for a value.
  class InvalidatingProvider < DictValueProvider
    attr_accessor :collection, :calls

    def try_get_bytes(key, destination, offset)
      @calls = (@calls || 0) + 1
      collection.clear if @calls == 1
      super
    end
  end

  def test_an_invalidate_during_a_resolve_keeps_its_result_out_of_the_cache
    # A value no longer than the template, so each resolve asks the provider once.
    provider = InvalidatingProvider.new("v" => "val")
    template = Source.new("t" => "${v}")
    collection = Collection.new(@ring).add_template_source(template).add_value_provider(provider)
    provider.collection = collection

    assert_equal "val", collection.decrypt("t")
    assert_equal [2, 2], [provider.calls, template.reads["t"]]
    assert_equal "val", collection.decrypt("t")
    assert_equal 2, template.reads["t"]
  end

  def test_a_clear_during_a_plain_lookup_does_not_remember_the_source
    source = Source.new("p" => "plain")
    collection = Collection.new(@ring).add(source)
    sizing = source.method(:max_decrypted_length)
    source.define_singleton_method(:max_decrypted_length) do |name|
      collection.clear
      sizing.call(name)
    end

    collection.decrypt("p")
    collection.decrypt("p")

    assert_equal 2, source.sizings["p"]
  end

  def test_names_match_exactly_though_the_resolved_store_ignores_case
    collection = Collection.new(@ring).add_template_source(Source.new("t" => "${a}", "T" => "${b}", "t!" => "${a}${b}"))
                           .add(Source.new("a" => "lower", "b" => "upper"))

    assert_equal(%w[lower upper lowerupper], %w[t T t!].map { |name| collection.decrypt(name) })
    assert_nil collection.decrypt("!t")
    assert_equal "lower", collection.decrypt("t")
  end

  def test_concurrent_lookups_all_see_the_resolved_value
    collection = collection()
    results = Array.new(8) { Thread.new { Array.new(20) { collection.decrypt("conn") } } }.flat_map(&:value)

    assert_equal ["Server=db;Password=s3cret"], results.uniq
  end

  def test_sensitive_logging_records_the_name
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) { collection.decrypt("conn") }

      assert_equal "conn", tracer.named(Names::DECRYPT).first.events.first.last["hkdfguard.name"]
    end
  end

  def test_the_collections_own_lookups_arent_counted
    collection = Collection.new(@ring).add_template_source(@config).add(@secrets)
    HkdfGuardTest::RecordingMeterProvider.record do |meter|
      assert_equal "Server=db;Password=s3cret", collection.decrypt("conn")
      assert_equal "Server=db;Password=s3cret", collection.decrypt("conn")

      assert_empty(meter.counters.values.flat_map(&:adds))
    end
  end

  def test_a_resolved_value_under_a_retired_key_is_resolved_again
    ring = HkdfGuardTest::FakeKeyRing.new
    collection = Collection.new(ring).add_template_source(@config).add(@secrets)

    assert_equal "Server=db;Password=s3cret", collection.decrypt("conn")
    ring.rotate
    ring.retire(1)
    @secrets["db-password"] = "after"

    assert_equal "Server=db;Password=after", collection.decrypt("conn")
    assert_equal 2, @config.reads["conn"]
  end

  def test_works_over_real_caches
    secrets = HkdfGuard::Cache::ProtectedCache.new(@ring)
    secrets.add("db-password", +"from cache")
    config = HkdfGuard::Cache::ProtectedCache.new(@ring)
    config.add("conn", +"pw=${db-password}")
    collection = Collection.new(@ring).add_template_source(config).add(secrets)

    assert_equal "pw=from cache", collection.decrypt("CONN")
  end
end
