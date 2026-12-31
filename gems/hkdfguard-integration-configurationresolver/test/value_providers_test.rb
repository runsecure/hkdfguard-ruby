# frozen_string_literal: true

require "test_helper"

class ValueProvidersTest < Minitest::Test
  include ResolverTestSupport

  # Sizes each value as sizes.shift says (the real size once exhausted); nil for a missing key.
  class ShiftingProvider < DictValueProvider
    def initialize(values, sizes)
      super(values)
      @sizes = sizes
    end

    protected

    def find_byte_count(key) = @sizes.empty? ? super : @sizes.shift
  end

  def test_a_bytes_provider_reads_a_value_as_a_string
    ["", "Ada", CAFE, "#{CHECK_MARK} \u{1F600}"].each do |value|
      status, text = DictValueProvider.new("k" => value).try_get_value("k")

      assert_equal [R::ValueStatus::FOUND, value, Encoding::UTF_8], [status, text, text.encoding]
    end
    assert_equal [R::ValueStatus::NOT_FOUND, nil], DictValueProvider.new({}).try_get_value("k")
  end

  def test_a_value_removed_or_resized_between_sizing_and_reading
    removed = ShiftingProvider.new({}, [3])

    assert_equal [R::ValueStatus::NOT_FOUND, nil], removed.try_get_value("k")
    [[1], [1, 2]].each do |sizes|
      assert_equal [R::ValueStatus::FOUND, "grown"], ShiftingProvider.new({ "k" => "grown" }, sizes).try_get_value("k")
    end
    error = assert_raises(R::ConfigurationKeyError) { ShiftingProvider.new({ "k" => "grown" }, [1, 1, 1]).try_get_value("k") }

    assert_equal ["k", R::ConfigurationKeyErrorCode::VALUE_UNSTABLE, nil], [error.key, error.error, error.source_index]
    assert_equal "The value for a configuration key could not be resolved (ValueUnstable).", error.message
  end

  def test_the_abstract_members_raise
    base = R::ValueProviderBase.new

    assert_raises(NotImplementedError) { base.try_get_bytes("k", filled(1), 0) }
    assert_raises(NotImplementedError) { base.try_get_value("k") }
    assert_raises(NotImplementedError) { Object.new.extend(R::ValueProvider).try_get_value("k") }
  end

  def test_a_composite_asks_its_providers_in_order
    first = DictValueProvider.new("a" => "first-a")
    second = DictValueProvider.new("a" => "second-a", "b" => "second-b")
    composite = R::CompositeValueProvider.new(first, second)

    assert_equal [R::ValueStatus::FOUND, "second-b"], composite.try_get_value("b")
    assert_equal [R::ValueStatus::NOT_FOUND, nil], composite.try_get_value("c")
    destination = filled(10)

    assert_equal [R::ValueStatus::FOUND, 7], composite.try_get_bytes("a", destination, 2)
    assert_equal "##first-a#".b, destination.read
    assert_equal [R::ValueStatus::FOUND, 8], composite.try_get_bytes("b", destination, 0)
    assert_equal [R::ValueStatus::NOT_FOUND, 0], composite.try_get_bytes("c", destination, 0)
    assert_equal [R::ValueStatus::DESTINATION_TOO_SMALL, 0], composite.try_get_bytes("a", destination, 4)
    assert_equal [first, second], composite.providers
    assert_predicate composite.providers, :frozen?
  end

  def test_a_composite_lets_errors_through_and_needs_providers
    composite = R::CompositeValueProvider.new(FailingValueProvider.new(IOError.new("down")),
                                              DictValueProvider.new("a" => "x"))

    assert_raises(IOError) { composite.try_get_bytes("a", filled(4), 0) }
    assert_raises(ArgumentError) { R::CompositeValueProvider.new }
    assert_raises(ArgumentError) { R::CompositeValueProvider.new(DictValueProvider.new({}), nil) }
  end

  def test_the_builder_uses_the_reader_and_providers_in_order
    token = R::DefaultToken.new
    reader = R::ConfigurationItemReader.new(token)
    reader.read_keys("${a} ${b}")
    resolver = R::ConfigurationResolverBuilder.new.with_token(token).with_reader(reader)
                                              .add_value_provider(DictValueProvider.new("a" => "1"))
                                              .add_value_provider(DictValueProvider.new("a" => "2", "b" => "3")).build

    assert_equal "1 3", resolve_to_s(resolver, "${a} ${b}")
    assert_equal 1, resolver.max_resolution_depth
    refute_predicate resolver, :ignore_unresolvable_placeholders?
  end

  def test_the_builder_applies_options_and_builds_a_new_resolver_each_time
    token = R::ConfigurationItemTokenBase.new(start_sequence: "<<", end_sequence: ">>")
    reader = R::ConfigurationItemReader.new(token)
    reader.read_keys("<<a>> <<b>>")
    builder = R::ConfigurationResolverBuilder.new.with_token(token).with_reader(reader)
                                             .add_value_provider(DictValueProvider.new("a" => "<<b>>", "b" => "B"))
                                             .ignore_unresolvable_placeholders.with_max_resolution_depth(2)
    resolver = builder.build

    assert_equal "B <<c>>", resolve_to_s(resolver, "<<a>> <<c>>".tap { reader.read_keys("<<a>> <<b>> <<c>>") })
    assert_predicate resolver, :ignore_unresolvable_placeholders?
    assert_equal 2, resolver.max_resolution_depth
    refute_same resolver, builder.build
    refute_predicate builder.ignore_unresolvable_placeholders(ignore: false).build, :ignore_unresolvable_placeholders?
  end

  def test_the_builder_needs_a_reader_and_a_provider_and_checks_its_arguments
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)

    assert_raises(HkdfGuard::InvalidOperationError) { R::ConfigurationResolverBuilder.new.add_value_provider(DictValueProvider.new({})).build }
    assert_raises(HkdfGuard::InvalidOperationError) { R::ConfigurationResolverBuilder.new.with_reader(reader).build }
    builder = R::ConfigurationResolverBuilder.new

    assert_raises(ArgumentError) { builder.with_token(nil) }
    assert_raises(ArgumentError) { builder.with_reader(nil) }
    assert_raises(ArgumentError) { builder.add_value_provider(nil) }
    assert_raises(ArgumentError) { builder.add_protected_cache(nil) }
    assert_raises(ArgumentError) { builder.with_max_resolution_depth(0) }
  end
end
