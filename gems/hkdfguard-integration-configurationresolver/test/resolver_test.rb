# frozen_string_literal: true

require "test_helper"
require_relative "../../../test/support/heap_scan"

class ResolverTest < Minitest::Test
  include ResolverTestSupport

  VALUES = {
    "Name" => "Ada", "value 1" => "ONE", "value2" => "TWO", "value3" => "THREE", "Db:Password" => "p@ss",
    "Empty" => "", "Unicode" => CAFE
  }.freeze

  NESTED = {
    "Url" => "https://${Host}:${Port}/", "Host" => "${Region}.db.internal", "Region" => "eu", "Port" => "5432",
    "Self" => "a${Self}", "Ping" => "${Pong}", "Pong" => "${Ping}", "Escaped" => "$${Region}",
    "Missing" => "[${ Nope }]", "Shrinks" => "${Region}!"
  }.freeze

  def new_resolver(**) = ReadingResolver.new(R::DefaultToken.new, DictValueProvider.new(VALUES), **)

  def nested(depth, **)
    ReadingResolver.new(R::DefaultToken.new, DictValueProvider.new(NESTED), max_resolution_depth: depth,
                                                                            also_allowed: NESTED.values, **)
  end

  def allow_listed
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    spy = SpyValueProvider.new(VALUES)
    [reader, R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, spy), spy]
  end

  def assert_resolves(resolver, source, expected)
    both(source).each { |form| assert_equal expected, resolve_to_s(resolver, form), source }
  end

  def assert_key_error(error, key, code, index)
    assert_equal [key, code, index], [error.key, error.error, error.source_index]
    assert_equal "The configuration item at index #{index} could not be resolved (#{code}).", error.message
  end

  def assert_wiped(destination) = assert_predicate(destination, :zero?)

  # Answers from SecretBuffers, outside Ruby's heap, so a heap scan sees only the resolver's copies.
  class BufferValueProvider < ResolverTestSupport::R::ValueProviderBase
    def initialize(values)
      super()
      @values = values
    end

    def try_get_bytes(key, destination, offset)
      value = @values.fetch(key)
      value.with_bytes { |bytes| destination.write(bytes, offset) }
      [ResolverTestSupport::R::ValueStatus::FOUND, value.bytesize]
    end
  end

  # L26 sweep (second review): neither the caller's UTF-8 source nor a value resolved again (a PEM
  # holding an item) leaves a copy of the secret: no .b of the source, no substring of a value.
  def test_resolving_leaves_no_copy_of_the_secret
    secret = HkdfGuardTest::HeapScan.secret
    pad = "x" * 1_000
    left = HkdfGuardTest::HeapScan.copies_left(secret) do
      values = { "Pem" => HkdfGuard::SecretBuffer.from(+"${Region}" << secret << pad),
                 "Region" => HkdfGuard::SecretBuffer.from(+"eu") }
      source = "#{secret}#{pad}${Pem}#{pad}"
      HkdfGuard::ArrayUtility.zero_memory(secret)
      reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
      reader.read_keys_all([source, "${Region}"])
      destination = HkdfGuard::SecretBuffer.new(4_000)
      R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, BufferValueProvider.new(values))
                                  .resolve(source, destination)
      HkdfGuard::ArrayUtility.zero_memory(source)
      [destination, *values.values].each(&:close)
    end

    assert_equal 0, left
  end

  def test_items_are_replaced
    {
      "" => "", "plain text" => "plain text", "${Name}" => "Ada", "Hello ${Name}!" => "Hello Ada!",
      "${ Name }" => "Ada", "${\tName\n}" => "Ada", "${Name}${Name}" => "AdaAda", "${Db:Password}" => "p@ss",
      "[${Empty}]" => "[]",
      "#{U_DIAERESIS}n#{I_DIAERESIS} ${Unicode} #{CHECK_MARK}" => "#{U_DIAERESIS}n#{I_DIAERESIS} #{CAFE} #{CHECK_MARK}",
      "this is my ${ value 1 }, and this is ${value2} and lastly this is ${value3}" =>
        "this is my ONE, and this is TWO and lastly this is THREE",
      "${Name}} extra" => "Ada} extra", "${Name} then ${unterminated" => "Ada then ${unterminated",
      "${} then ${Name}" => "${} then Ada"
    }.each { |source, expected| assert_resolves(new_resolver, source, expected) }
    assert_equal "Ada", resolve_to_s(new_resolver, "${Name}".encode("UTF-16LE"))
  end

  def test_text_without_complete_items_is_copied_unchanged
    ["${}", "${ }", "start ${Name", "} stray end }", "$ {Name} $Name {Name}"].each do |source|
      assert_resolves(new_resolver, source, source)
    end
  end

  def test_returns_the_count_and_leaves_the_rest_of_the_destination
    { ["x=${Name}", 16] => "x=Ada#{'#' * 11}", ["${Unicode}", 8] => "#{CAFE}###" }.each do |(source, length), expected|
      both(source).each do |form|
        destination = filled(length)

        assert_equal expected.bytesize - expected.count("#"), new_resolver.resolve(form, destination)
        assert_equal expected.b, destination.read
      end
    end
  end

  def test_a_destination_exactly_the_resolved_length_is_enough
    assert_resolves(new_resolver.tap { |r| assert r }, "x=${Name}", "x=Ada")
    both("x=${Unicode}").each { |form| assert_equal "x=#{CAFE}", resolve_to_s(new_resolver, form, 7) }
    both("x=${Name}").each { |form| assert_equal "x=Ada", resolve_to_s(new_resolver, form, 5) }
    assert_equal 0, new_resolver.resolve("", HkdfGuard::SecretBuffer.new(0))
  end

  def test_the_tokens_sequences_mark_items
    {
      ["{{", "}}", "{{Name}} and ${Name}"] => "Ada and ${Name}",
      ["{{", "}}", "{{ Name }}{{Name}"] => "Ada{{Name}",
      ["<%", "%>", "<%Db:Password%>"] => "p@ss",
      [LEFT_GUILLEMET, RIGHT_GUILLEMET,
       "#{LEFT_GUILLEMET} Unicode #{RIGHT_GUILLEMET} and #{LEFT_GUILLEMET}Name#{RIGHT_GUILLEMET}"] =>
        "#{CAFE} and Ada"
    }.each do |(start, stop, source), expected|
      token = R::ConfigurationItemTokenBase.new(start_sequence: start, end_sequence: stop)

      assert_resolves(ReadingResolver.new(token, DictValueProvider.new(VALUES)), source, expected)
    end
  end

  def test_values_are_written_straight_into_the_destination
    { ["ab-${Name}-${value2}", %w[Name value2], [29, 25]] => "ab-Ada-TWO",
      ["#{U_DIAERESIS}-${Unicode}", ["Unicode"],
       [29]] => "#{U_DIAERESIS}-#{CAFE}" }.each do |(source, keys, rooms), expected|
      both(source).each do |form|
        spy = SpyValueProvider.new(VALUES)

        assert_equal expected, resolve_to_s(ReadingResolver.new(R::DefaultToken.new, spy), form, 32)
        assert_equal [keys, rooms], [spy.calls, spy.rooms]
      end
    end
  end

  def test_values_are_never_read_as_strings_even_on_failure
    [["${Name} ${missing}", 64], ["${Name} ${value2}", 5]].each do |source, length|
      both(source).each do |form|
        destination = filled(length)

        assert_raises(R::ConfigurationKeyError, R::DestinationTooSmallError) do
          ReadingResolver.new(R::DefaultToken.new, SpyValueProvider.new(VALUES)).resolve(form, destination)
        end
        assert_wiped destination
      end
    end
  end

  def test_constructor_refusals
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    provider = DictValueProvider.new(VALUES)

    assert_raises(ArgumentError) { R::ConfigurationItemResolver.new(nil, reader, provider) }
    assert_raises(ArgumentError) { R::ConfigurationItemResolver.new(R::DefaultToken.new, nil, provider) }
    assert_raises(ArgumentError) { R::ConfigurationItemResolver.new(R::DefaultToken.new, reader) }
    assert_raises(ArgumentError) { R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, provider, nil) }
    resolver = R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, provider)

    assert_equal 1, resolver.max_resolution_depth
    refute_predicate resolver, :ignore_unresolvable_placeholders?
    [0, -1, 1.5].each do |depth|
      error = assert_raises(ArgumentError) do
        R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, provider, max_resolution_depth: depth)
      end

      assert_match(/max_resolution_depth/, error.message)
    end
    assert_raises(ArgumentError) { resolver.resolve("x", +"not a buffer") }
    assert_raises(ArgumentError) { resolver.resolve(42, filled(4)) }
  end

  def test_several_providers_in_priority_order
    first = DictValueProvider.new("Name" => "first")
    second = DictValueProvider.new("Name" => "second", "Other" => "other")

    assert_resolves(ReadingResolver.new(R::DefaultToken.new, first, second), "${Name} ${Other}", "first other")
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(ReadingResolver.new(R::DefaultToken.new, first, second), "x ${None}") }

    assert_key_error(error, "None", R::ConfigurationKeyErrorCode::NOT_FOUND, 2)
    long = DictValueProvider.new("Name" => "a much longer value")
    error = assert_raises(R::DestinationTooSmallError) do
      resolve_to_s(ReadingResolver.new(R::DefaultToken.new, long, first), "${Name}", 10)
    end

    assert_equal "The destination is too small for the resolved text.", error.message
  end

  def test_unresolvable_placeholders_can_be_kept
    resolver = new_resolver(ignore_unresolvable_placeholders: true)

    { "${Missing}" => "${Missing}", "a ${ Missing } ${Name}" => "a ${ Missing } Ada" }.each do |source, expected|
      assert_resolves(resolver, source, expected)
    end
    token = R::ConfigurationItemTokenBase.new(start_sequence: "<<", end_sequence: ">>")

    assert_resolves(ReadingResolver.new(token, DictValueProvider.new(VALUES), ignore_unresolvable_placeholders: true),
                    "<<Gone>> <<Name>>", "<<Gone>> Ada")
    [8, 9].each do |length|
      destination = filled(length)

      assert_raises(R::DestinationTooSmallError) { resolver.resolve("ab ${Gone}", destination) }
      assert_wiped destination
    end
  end

  def test_kept_placeholders_still_need_permission_and_provider_errors_propagate
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    reader.read_keys("${Name}")
    resolver = R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, DictValueProvider.new(VALUES),
                                                ignore_unresolvable_placeholders: true)
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(resolver, "${Name} ${Other}") }

    assert_key_error(error, "Other", R::ConfigurationKeyErrorCode::NOT_ALLOWED, 8)
    failing = ReadingResolver.new(R::DefaultToken.new, FailingValueProvider.new(IOError.new("provider failed")),
                                  ignore_unresolvable_placeholders: true)

    assert_raises(IOError) { resolve_to_s(failing, "${Name}") }
  end

  def test_keys_read_from_a_trusted_template_resolve_in_another_source
    reader, resolver, spy = allow_listed
    reader.read_keys("Server=db;Password=${Db:Password};User=${Name}")

    assert_resolves(resolver, "${Name}:${Db:Password}", "Ada:p@ss")
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(resolver, "${Name} ${value2}") }

    assert_key_error(error, "value2", R::ConfigurationKeyErrorCode::NOT_ALLOWED, 8)
    refute_includes spy.calls, "value2"
  end

  def test_nothing_is_resolved_before_keys_are_read_and_the_latest_read_applies
    reader, resolver, = allow_listed

    assert_equal "plain", resolve_to_s(resolver, "plain")
    assert_raises(R::ConfigurationKeyError) { resolve_to_s(resolver, "${Name}") }
    reader.read_keys("${Name}")

    assert_equal "Ada", resolve_to_s(resolver, "${Name}")
    reader.read_keys("${value2}")

    assert_raises(R::ConfigurationKeyError) { resolve_to_s(resolver, "${Name}") }
  end

  def test_a_missing_key_raises_and_wipes_the_destination
    [["${missing}", "missing", 0], ["abc ${Name} ${ missing }", "missing", 12],
     ["#{E_ACUTE}${missing}", "missing", 2]].each do |source, key, index|
      both(source).each do |form|
        destination = filled(64)
        error = assert_raises(R::ConfigurationKeyError) { new_resolver.resolve(form, destination) }

        assert_key_error(error, key, R::ConfigurationKeyErrorCode::NOT_FOUND, index)
        refute_includes error.message, key
        assert_wiped destination
      end
    end
  end

  def test_a_destination_too_small_raises_and_wipes_it
    [["0123456789", 9], ["${Name}", 2], ["abc ${Name}", 5], ["$${Name}", 6]].each do |source, length|
      destination = filled(length)

      assert_raises(R::DestinationTooSmallError) { new_resolver.resolve(source, destination) }
      assert_wiped destination
    end
  end

  def test_a_provider_error_propagates_and_wipes_the_destination
    resolver = ReadingResolver.new(R::DefaultToken.new, FailingValueProvider.new(IOError.new("provider failed")))
    destination = filled(16)

    assert_raises(IOError) { resolver.resolve("ab ${Name}", destination) }
    assert_wiped destination
  end

  def test_a_provider_that_reports_more_than_the_room_is_an_error
    liar = Class.new do
      include R::ValueProvider

      def try_get_bytes(_key, destination, offset) = [R::ValueStatus::FOUND, destination.bytesize - offset + 1]
    end

    error = assert_raises(HkdfGuard::InvalidOperationError) do
      resolve_to_s(ReadingResolver.new(R::DefaultToken.new, liar.new), "ab ${x}", 8)
    end

    assert_equal "A value provider reported writing 6 bytes into 5.", error.message
  end

  def test_escaped_start_sequences_are_copied_without_the_escape
    {
      "$${Name}" => "${Name}", "$${" => "${", "$${Name} is ${Name}" => "${Name} is Ada", "$$${Name}" => "$${Name}",
      "$${a ${Name}}" => "${a Ada}", "$ ${Name} $$" => "$ Ada $$", "#{E_ACUTE} $${Unicode}" => "#{E_ACUTE} ${Unicode}"
    }.each { |source, expected| assert_resolves(new_resolver, source, expected) }
  end

  def test_an_escaped_item_needs_no_permission
    reader, resolver, spy = allow_listed
    reader.read_keys("${Name}")

    assert_resolves(resolver, "${Name} $${Db:Password}", "Ada ${Db:Password}")
    assert_equal ["Name"] * 3, spy.calls
  end

  def test_the_tokens_escape_sequence
    { nil => "$Ada \\Ada", "\\" => "$Ada {{Name}}" }.each do |escape, expected|
      token = R::ConfigurationItemTokenBase.new(start_sequence: "{{", end_sequence: "}}", escape_sequence: escape)

      assert_resolves(ReadingResolver.new(token, DictValueProvider.new(VALUES)), "${{Name}} \\{{Name}}", expected)
    end
  end

  def test_items_in_values_resolve_up_to_the_maximum_depth
    {
      [1, "${Url}"] => "https://${Host}:${Port}/", [2, "${Url}"] => "https://${Region}.db.internal:5432/",
      [3, "${Url}"] => "https://eu.db.internal:5432/", [10, "go ${Url} now"] => "go https://eu.db.internal:5432/ now",
      [1, "${Escaped}"] => "$${Region}", [2, "${Escaped}"] => "${Region}", [2, "${Ping}"] => "${Ping}",
      [2, "${Port}${Host}"] => "5432eu.db.internal"
    }.each { |(depth, source), expected| assert_resolves(nested(depth), source, expected) }
  end

  def test_a_value_leading_back_to_its_key_is_a_cycle
    [[2, "${Self}", "Self", 0], [5, "x ${Self}", "Self", 2], [3, "${Ping}", "Ping", 0],
     [10, "ab ${Pong}", "Pong", 3]].each do |depth, source, key, index|
      both(source).each do |form|
        destination = filled(256)
        error = assert_raises(R::ConfigurationKeyError) { nested(depth).resolve(form, destination) }

        assert_key_error(error, key, R::ConfigurationKeyErrorCode::CYCLE, index)
        assert_wiped destination
      end
    end
  end

  def test_a_key_in_a_value_must_be_allowed_and_is_reported_at_the_sources_item
    reader = R::ConfigurationItemReader.new(R::DefaultToken.new)
    reader.read_keys("${Url}")
    resolver = R::ConfigurationItemResolver.new(R::DefaultToken.new, reader, DictValueProvider.new(NESTED),
                                                max_resolution_depth: 2)
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(resolver, "xy ${Url}") }

    assert_key_error(error, "Host", R::ConfigurationKeyErrorCode::NOT_ALLOWED, 3)
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(nested(2), "abc ${Missing}") }

    assert_key_error(error, "Nope", R::ConfigurationKeyErrorCode::NOT_FOUND, 4)
    assert_equal "abc [${ Nope }]", resolve_to_s(nested(2, ignore_unresolvable_placeholders: true), "abc ${Missing}")
  end

  def test_a_value_that_shrinks_when_resolved_leaves_no_trace_of_the_raw_value
    destination = filled(32)
    written = nested(2).resolve("${Shrinks}", destination)

    assert_equal "eu!".b, destination.read(0, written)
    assert_equal "#{"\0" * 7}#{'#' * 22}".b, destination.read(written)
  end

  def test_a_provider_key_error_is_reported_at_its_item_unless_it_has_a_position
    unstable = Class.new do
      include R::ValueProvider

      def initialize(index) = @index = index

      def try_get_bytes(key, _destination, _offset)
        raise R::ConfigurationKeyError.new(key, R::ConfigurationKeyErrorCode::VALUE_UNSTABLE, @index)
      end
    end

    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(ReadingResolver.new(R::DefaultToken.new, unstable.new(nil)), "ab ${k}") }

    assert_key_error(error, "k", R::ConfigurationKeyErrorCode::VALUE_UNSTABLE, 3)
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(ReadingResolver.new(R::DefaultToken.new, unstable.new(9)), "ab ${k}") }

    assert_equal 9, error.source_index
  end

  def test_a_resolved_json_template_loads_as_configuration
    template = <<~JSON
      {"ConnectionStrings": {"Db": "Server=db;Password=${Db:Password}"}, "Greeting": "Hello ${Name}",
       "Literal": "$${NotAKey}"}
    JSON

    config = JSON.parse(resolve_to_s(new_resolver, template, 512))

    assert_equal "Server=db;Password=p@ss", config["ConnectionStrings"]["Db"]
    assert_equal ["Hello Ada", "${NotAKey}"], config.values_at("Greeting", "Literal")
  end

  def test_an_unterminated_item_in_json_runs_to_the_next_closing_brace
    error = assert_raises(R::ConfigurationKeyError) { resolve_to_s(new_resolver, '{"a": "${Name", "b": 1}') }

    assert_equal ['Name", "b": 1', R::ConfigurationKeyErrorCode::NOT_FOUND], [error.key, error.error]
  end
end
