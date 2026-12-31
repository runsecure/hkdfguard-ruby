# frozen_string_literal: true

require_relative "test_helper"
require_relative "../../../test/support/heap_scan"
require "json"

class SecretJsonBodyTest < Minitest::Test
  include CacheTest

  Body = HkdfGuard::Cache::SecretJsonBody

  def setup
    @cache = remote(miss_lifetime: 0)
  end

  # Runs capture inside a fetch, as a store's client does; returns the redacted body and the value cached.
  def capture(body, text = "value", base64 = nil, **options)
    @cache = remote(miss_lifetime: 0)
    @cache = remote(miss_lifetime: 0)
    redacted = nil
    @cache.on_fetch = ->(_, sink) { redacted = Body.capture(body.dup, sink, text, base64, **options) }
    cached = @cache.decrypt_bytes("item")&.read
    [redacted, cached]
  end

  def capture_keys(body, path, **options)
    @cache.on_fetch = ->(_, sink) { Body.capture_keys(body.dup, sink, path, **options) }
  end

  def refused(body, text = "value", base64 = nil, **options)
    @cache.on_fetch = ->(_, sink) { Body.capture(body.dup, sink, text, base64, **options) }
    assert_raises(HkdfGuard::InvalidDataError) { @cache.decrypt("item") }
  end

  def test_the_text_value_is_handed_over_and_blanked_in_the_body
    redacted, cached = capture('{"id":"x","value":"s3cret","n":1}')

    assert_equal "s3cret", cached
    assert_equal '{"id":"x","value":"","n":1}', redacted
    assert_equal Encoding::UTF_8, redacted.encoding
  end

  def test_the_body_is_wiped
    body = +'{"value":"s3cret"}'
    @cache.on_fetch = ->(_, sink) { Body.capture(body, sink, "value") }
    @cache.decrypt("item")

    assert_equal "\0" * 18, body
    assert_equal Encoding::UTF_8, body.encoding
  end

  # L26 (second review): the redacted body is built without a substring of the body, so wiping the
  # body leaves no copy of the secret, whether the body is short (embedded) or long.
  def test_capture_leaves_no_copy_of_the_secret
    [40, 5_000].each do |padding|
      secret = HkdfGuardTest::HeapScan.secret
      # The padding follows the value: the old code's tail substring, from the value's end, shared
      # the body when it was too long to embed.
      body = +'{"value":"' << secret << %(","id":"#{'x' * padding}"})
      @cache = remote(miss_lifetime: 0)
      left = HkdfGuardTest::HeapScan.copies_left(secret) do
        HkdfGuard::ArrayUtility.zero_memory(secret)
        @cache.on_fetch = ->(_, sink) { Body.capture(body, sink, "value") }
        @cache.decrypt_bytes("item").close
      end

      assert_equal 0, left, "copies of the secret left with a #{padding}-byte padding"
    end
  end

  def test_a_frozen_body_is_read_from_a_copy
    @cache.on_fetch = ->(_, sink) { Body.capture('{"value":"s3cret"}', sink, "value") }

    assert_equal "s3cret", @cache.decrypt("item")
  end

  def test_the_base64_value_is_handed_over_decoded
    redacted, cached = capture('{"SecretString":null,"SecretBinary":"AAH+/w=="}', "SecretString", "SecretBinary")

    assert_equal "\x00\x01\xFE\xFF".b, cached
    assert_equal '{"SecretString":null,"SecretBinary":""}', redacted
  end

  def test_escapes_are_unescaped
    _, cached = capture('{"value":"a\"b\\\\cé\n\u00e9\ud83d\ude00"}')

    assert_equal "a\"b\\cé\né😀", cached.force_encoding(Encoding::UTF_8)
  end

  def test_a_nested_property_of_the_same_name_is_left_alone
    redacted, cached = capture('{"tags":{"value":"tag"},"list":[{"value":"x"}],"value":"top"}')

    assert_equal "top", cached
    assert_equal '{"tags":{"value":"tag"},"list":[{"value":"x"}],"value":""}', redacted
  end

  def test_no_non_empty_string_value_hands_nothing_over
    ['{"other":"x"}', '{"value":null}', '{"value":42}', '{"value":""}'].each do |body|
      redacted, cached = capture(body)

      assert_nil cached
      assert_equal body, redacted
    end
  end

  def test_empty_duplicates_are_blanked_alongside_the_value
    redacted, cached = capture('{"value":"","value":"s","value":""}')

    assert_equal "s", cached
    assert_equal '{"value":"","value":"","value":""}', redacted
  end

  def test_a_body_that_cant_be_trusted_is_refused_and_nothing_is_cached
    [['{"value":"a","value":"b"}', "value", nil],
     ['{"SecretString":"a","SecretBinary":"Yg=="}', "SecretString", "SecretBinary"],
     ['{"SecretBinary":"not base64!"}', "SecretString", "SecretBinary"],
     ['["value"]', "value", nil], ['{"value":"unterminated', "value", nil], ["", "value", nil],
     ['{"value":"x"} trailing', "value", nil], ['{"value":"\ud800"}', "value", nil]].each do |body, text, base64|
      refused(body, text, base64)
      @cache.on_fetch = nil

      assert_nil @cache.decrypt("item"), body
    end
  end

  def test_a_malformed_secret_is_reported_by_position_only
    [['{"value":"s3cr\qt"}', 15], ["{\"value\":\"s3cr\u0001t\"}", 14], ["{\"a\":1,\n \"value\":\"s3cr\u0001t\"}", 14]]
      .each do |body, position|
        error = refused(body)
        line = body.count("\n")

        assert_equal "The response body isn't valid JSON (at byte #{position} of line #{line}).", error.message
        assert_nil error.cause
      end
  end

  def test_a_large_body_is_read_whole
    padding = "x" * 100_000
    redacted, cached = capture(%({"pad":"#{padding}","value":"s3cret"}))

    assert_equal "s3cret", cached
    assert_equal %({"pad":"#{padding}","value":""}), redacted
  end

  def test_a_body_at_the_limit_is_refused
    refused("\0" * Body::MAX_BODY_LENGTH)
    error = refused(" " * Body::MAX_BODY_LENGTH)

    assert_equal "The response body is 1048576 bytes or more.", error.message
  end

  def test_a_body_refused_for_its_length_is_wiped
    body = %({"value":"#{'s' * Body::MAX_BODY_LENGTH}"})
    @cache.on_fetch = ->(_, sink) { Body.capture(body, sink, "value", nil) }

    assert_raises(HkdfGuard::InvalidDataError) { @cache.decrypt("item") }
    assert_equal "\0" * body.bytesize, body.b
  end

  def test_a_nested_value_is_handed_over_and_only_it_is_blanked
    body = '{"value":"top","data":{"value":"middle","data":{"other":1,"value":"s3cret"},"metadata":{"value":"m"}}}'
    redacted, cached = capture(body, object_path: %w[data data])

    assert_equal "s3cret", cached
    assert_equal '{"value":"top","data":{"value":"middle","data":{"other":1,"value":""},"metadata":{"value":"m"}}}',
                 redacted
    _, cached = capture('{"data":{"value":"symbols"}}', object_path: [:data])

    assert_equal "symbols", cached
  end

  def test_a_path_leading_to_no_object_hands_nothing_over
    ['{"data":null}', '{"data":"value"}', '{"data":[{"value":"x"}]}', '{"other":{"value":"x"}}'].each do |body|
      assert_nil capture(body, object_path: ["data"])[1], body
    end
  end

  def test_a_secret_property_in_another_case_is_refused
    [['{"secretString":"s3cret"}', "SecretString", "SecretBinary"],
     ['{"SECRETSTRING":"s3cret"}', "SecretString", "SecretBinary"],
     ['{"secretBinary":"AAH+/w=="}', "SecretString", "SecretBinary"], ['{"Value":"s3cret"}', "value", nil],
     ['{"V\u0061lue":"s3cret"}', "value", nil],
     ['{"SecretString":null,"secretString":"s3cret"}', "SecretString", "SecretBinary"]].each do |body, text, base64|
      assert_includes refused(body, text, base64).message, "only in case"
    end
    assert_includes refused('{"Data":{"value":"s3cret"}}', object_path: ["data"]).message,
                    "'Data', which differs from 'data'"
  end

  def test_other_properties_in_any_case_and_long_names_are_left_alone
    long = "v" * 100
    redacted, cached = capture(%({"Name":"n","ARN":"a","#{long}":"x","SecretString":"s3cret"}), "SecretString",
                               "SecretBinary")

    assert_equal "s3cret", cached
    assert_equal %({"Name":"n","ARN":"a","#{long}":"x","SecretString":""}), redacted
  end

  def test_values_under_duplicate_parents_are_refused
    refused('{"data":{"value":"a"},"data":{"value":"b"}}', object_path: ["data"])
  end

  def test_a_text_value_holding_a_json_object_is_handed_over_whole_and_by_key_but_a_base64_one_is_not
    json = '{"user":"app","pass":"s3cret"}'
    @cache.on_fetch = lambda { |_, sink|
      Body.capture(%({"SecretString":#{JSON.generate(json)}}), sink, "SecretString", "SecretBinary")
    }

    assert_equal "s3cret", @cache.decrypt("item#pass")
    assert_equal "app", @cache.decrypt("item#user")
    assert_equal json, @cache.decrypt("item")

    binary = %({"SecretBinary":"#{[json].pack('m0')}"})
    @cache.on_fetch = ->(_, sink) { Body.capture(binary.dup, sink, "SecretString", "SecretBinary") }

    assert_equal json, @cache.decrypt("binary")
    assert_nil @cache.decrypt("binary#pass")
  end

  def test_capture_keys_hands_over_every_member_of_the_object_at_the_path
    body = '{"data":{"data":{"username":"app","password":"s3cret","port":5432},"metadata":{"version":3}},"value":"top"}'
    capture_keys(body, %w[data data])

    assert_equal "s3cret", @cache.decrypt("item#password")
    assert_equal "app", @cache.decrypt("item#username")
    assert_equal "5432", @cache.decrypt("item#port")
    %w[item item#version item#value].each { |name| assert_nil @cache.decrypt(name) }
  end

  def test_capture_keys_with_no_keys_at_the_path_hands_nothing_over
    ['{"data":{"data":null}}', '{"data":{"other":{"k":"v"}}}', '{"data":{"data":{}}}'].each do |body|
      capture_keys(body, %w[data data])

      assert_nil @cache.decrypt("item#k")
    end
  end

  def test_capture_keys_refuses_a_body_that_cant_be_trusted
    ['{"data":{"k":"a"},"data":{"k":"b"}}', '{"data":{"k":"a","k":"b"}}', '{"data":{"k":"a",}}',
     '["data"]'].each do |body|
      capture_keys(body, ["data"])

      assert_raises(HkdfGuard::InvalidDataError, body) { @cache.decrypt("item#k") }
    end
  end

  def test_capture_keys_refuses_a_body_without_the_required_object
    ["{}", '{"data":null}', '{"data":{}}', '{"data":{"data":{"k":"v"}}}', '{"data":{"data":{"k":"v"},"metadata":null}}',
     '{"data":{"data":{"k":"v"},"metadata":[]}}', '{"metadata":{},"data":{"data":{"k":"v"}}}',
     '{"data":{"data":{"metadata":{}}}}', '{"data":{"Metadata":{}}}'].each do |body|
      capture_keys(body, %w[data data], required_object: %w[data metadata])
      error = assert_raises(HkdfGuard::InvalidDataError, body) { @cache.decrypt("item#k") }

      assert_equal "The response body has no 'data.metadata' object.", error.message
    end
    capture_keys('{"data":{"metadata"', %w[data data], required_object: %w[data metadata])

    assert_match(/isn't valid JSON/, assert_raises(HkdfGuard::InvalidDataError) { @cache.decrypt("item#k") }.message)
  end

  def test_capture_keys_reads_a_body_with_the_required_object
    ['{"data":{"data":{"k":"v"},"metadata":{}}}', '{"x":[{"data":1}],"data":{"metadata":{"a":1},"data":{"k":"v"}}}',
     '{"data":{"meta\\u0064ata":{},"data":{"k":"v"}}}'].each_with_index do |body, index|
      capture_keys(body, %w[data data], required_object: %w[data metadata])

      assert_equal "v", @cache.decrypt("item#{index}#k"), body
    end
    capture_keys('{"data":{"data":null,"metadata":{"version":3}}}', %w[data data], required_object: %w[data metadata])

    assert_nil @cache.decrypt("item#k")
  end

  def test_capture_keys_returns_nil
    @cache.on_fetch = ->(_, sink) { assert_nil Body.capture_keys(+'{"k":"v"}', sink, []) }

    assert_equal "v", @cache.decrypt("item#k")
  end

  def test_the_arguments_are_checked
    @cache.on_fetch = lambda do |_, sink|
      assert_raises(ArgumentError) { Body.capture(nil, sink, "value") }
      assert_raises(ArgumentError) { Body.capture(+"{}", nil, "value") }
      assert_raises(ArgumentError) { Body.capture(+"{}", sink, "") }
      assert_raises(ArgumentError) { Body.capture(+"{}", sink, nil) }
      assert_raises(ArgumentError) { Body.capture(+"{}", sink, "value", object_path: ["data", ""]) }
      assert_raises(ArgumentError) { Body.capture(+"{}", sink, "value", object_path: [nil]) }
      assert_raises(ArgumentError) { Body.capture_keys(+"{}", sink, nil) }
    end

    assert_nil @cache.decrypt("item")
  end

  def test_extract_takes_the_raw_value_out_for_the_caller_to_check
    body = +'{"name":"n","payload":{"data":"c2Vj\u0072ZXQ=","dataCrc32c":"1"},"data":"top"}'
    buffer, redacted = Body.extract(body, "data", object_path: ["payload"])

    assert_equal "c2VjrZXQ=", buffer.read
    assert_equal '{"name":"n","payload":{"data":"","dataCrc32c":"1"},"data":"top"}', redacted
    assert(body.bytes.all?(&:zero?))
  ensure
    buffer&.close
  end

  def test_extract_without_a_value_returns_nil
    [+'{"payload":{}}', +'{"payload":{"data":null}}', +'{"payload":{"data":""}}', +'{"data":"x"}'].each do |body|
      buffer, redacted = Body.extract(body, "data", object_path: ["payload"])

      assert_nil buffer
      assert_kind_of String, redacted
    end
  end

  def test_extract_refuses_two_values_and_closes_what_it_took
    error = assert_raises(HkdfGuard::InvalidDataError) { Body.extract(+'{"data":"a","data":"b"}', "data") }

    assert_includes error.message, "more than one secret value"
    assert_raises(ArgumentError) { Body.extract(+"{}", "") }
    assert_raises(ArgumentError) { Body.extract(+"{}", nil) }
    assert_raises(ArgumentError) { Body.extract(nil, "data") }
  end
end
