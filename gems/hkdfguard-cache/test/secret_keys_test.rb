# frozen_string_literal: true

require_relative "test_helper"

# Names holding a key ("secret#key"): one fetch caching a secret's keys, and SecretValueSink's key setters.
class SecretKeysTest < Minitest::Test
  include CacheTest

  # A key/value secret as AWS Secrets Manager's console stores one.
  KEY_VALUE_SECRET = <<~JSON
    {
      "test-credential-1": "This is my first credential",
      "service-credential-3": "This is my third credential",
      "api-credential-21": "0k4sBPf0vQw6SDn6r7g4lMODn9bB5JrXyYVkvhFl3f0oM2xVhW3vXKz6u4Fuw2VwCs+6xXK8WaF9JUYg9l0L8Q==",
      "domain-credential-17": "fakedomain/thiscredential"
    }
  JSON

  def json_fetch(json) = ->(_, sink) { sink.set_bytes_with_json_keys(+json) }

  def test_one_fetch_caches_the_whole_value_and_every_key
    cache = remote
    cache.on_fetch = json_fetch(KEY_VALUE_SECRET)

    assert_equal "0k4sBPf0vQw6SDn6r7g4lMODn9bB5JrXyYVkvhFl3f0oM2xVhW3vXKz6u4Fuw2VwCs+6xXK8WaF9JUYg9l0L8Q==",
                 cache.decrypt("creds#api-credential-21")
    assert_equal "This is my first credential", cache.decrypt("creds#test-credential-1")
    assert_equal "This is my third credential", cache.decrypt("creds#service-credential-3")
    assert_equal "fakedomain/thiscredential", cache.decrypt("creds#domain-credential-17")
    assert_equal KEY_VALUE_SECRET, cache.decrypt("creds")
    assert_equal ["creds"], cache.fetches
  end

  def test_concurrent_misses_on_different_keys_share_one_fetch
    cache = remote
    release = Queue.new
    cache.on_fetch = lambda do |_, sink|
      release.pop
      sink.set_bytes_with_json_keys(+'{"a":"1","b":"2","c":"3"}')
    end
    lookups = %w[s#a s#b s#c s].map { |name| Thread.new { cache.decrypt(name) } }
    sleep 0.2
    release << true

    assert_equal ["1", "2", "3", '{"a":"1","b":"2","c":"3"}'], lookups.map(&:value)
    assert_equal ["s"], cache.fetches
  end

  def test_a_key_the_secret_doesnt_hold_is_missing_and_fetched_again_without_replacing_what_is_cached
    clock = ManualClock.new
    cache = remote(clock: clock.to_proc)
    cache.on_fetch = json_fetch('{"a":"first"}')

    assert_equal "first", cache.decrypt("s#a")
    2.times { assert_nil cache.decrypt("s#b") }
    assert_equal 2, cache.fetches.size

    clock.advance(C::RemoteSecretCache::DEFAULT_MISS_LIFETIME)
    cache.on_fetch = json_fetch('{"a":"second","b":"added"}')

    assert_equal "added", cache.decrypt("s#b")
    assert_equal "first", cache.decrypt("s#a")
    assert_equal 3, cache.fetches.size
  end

  def test_keys_are_matched_exactly_even_where_secret_names_ignore_case
    cache = remote(C::SecretNameMatching::IGNORE_ASCII_CASE)
    cache.on_fetch = json_fetch('{"Key":"upper","key":"lower"}')

    assert_equal "upper", cache.decrypt("Db#Key")
    assert_equal "lower", cache.decrypt("DB#key")
    assert_equal "upper", cache.decrypt("db#Key")
    assert_nil cache.decrypt("db#KEY")
    assert_equal %w[Db db], cache.fetches
  end

  def test_under_exact_matching_secret_names_and_keys_are_both_exact
    cache = remote
    cache.on_fetch = ->(name, sink) { sink.set_bytes_with_json_keys(%({"Pass":"#{name}"})) }

    assert_equal "Prod/Db", cache.decrypt("Prod/Db#Pass")
    assert_equal "prod/db", cache.decrypt("prod/db#Pass")
    assert_nil cache.decrypt("prod/db#pass")
  end

  def test_a_name_whose_secret_or_key_isnt_one_is_missing_without_a_fetch
    cache = remote
    ["s#", "s#a#b", "s#a b", "s#bang!", "s#café", "#key", "in:valid#key"].each do |name|
      assert_nil cache.decrypt(name), name
      assert_nil cache.max_decrypted_length(name)
    end
    assert_empty cache.fetches
  end

  def test_valid_key_accepts_printable_ascii_but_space_bang_and_hash_up_to_the_limit
    valid = ["a", "ConnectionStrings:Admin", "\"$%&'()*+,-./0-9;<=>?@A-Z[\\]^_`a-z{|}~", "k" * 256]

    assert_empty(valid.reject { |key| C::RemoteSecretCache.valid_key?(key) })
    [nil, "", "k" * 257, "a b", "a!", "a#", "tab\t", "del\u007f", "\xff".b, "caf\xC3".dup.force_encoding("UTF-8"),
     "k".encode("UTF-16LE"), :key].each { |key| refute C::RemoteSecretCache.valid_key?(key), key.inspect }
  end

  def test_with_a_default_key_a_name_without_one_reads_that_key
    cache = remote
    cache.default_key_to_read = "value"
    cache.on_fetch = lambda do |_, sink|
      sink.set_text(+"the whole value")
      sink.set_key_bytes("value", +"the default key")
      sink.set_key_bytes("other", +"another key")
    end

    assert_equal "the default key", cache.decrypt("s")
    assert_equal "the default key", cache.decrypt("s#value")
    assert_equal "another key", cache.decrypt("s#other")
    assert_equal 1, cache.fetches.size
  end

  def test_set_key_bytes_wipes_what_its_given_and_refuses_an_invalid_key
    cache = remote
    given = +"\x01\x02\x03"
    refused = +"\x04\x05\x06"
    cache.on_fetch = lambda do |_, sink|
      assert_raises(ArgumentError) { sink.set_key_bytes("not a key", refused) }
      assert_raises(ArgumentError) { sink.set_key_bytes(nil, +"x") }
      sink.set_key_bytes("k", given)
    end

    assert_equal "\x01\x02\x03".b, cache.decrypt_bytes("s#k").read
    assert_equal "\0\0\0", given
    assert_equal "\0\0\0", refused
  end

  def test_setting_a_key_twice_raises_and_nothing_is_cached
    cache = remote(miss_lifetime: 0)
    cache.on_fetch = lambda do |_, sink|
      sink.set_key_bytes("k", +"first")
      sink.set_text(+"whole")
      sink.set_key_bytes("k", +"second")
    end

    assert_raises(HkdfGuard::InvalidOperationError) { cache.decrypt("s#k") }
    cache.on_fetch = nil

    assert_nil cache.decrypt("s")
    assert_nil cache.decrypt("s#k")
  end

  def test_an_empty_key_is_missing_and_can_still_be_set_afterwards
    cache = remote
    cache.on_fetch = lambda do |_, sink|
      sink.set_key_bytes("k", +"")
      sink.set_key_bytes("k", +"set")
    end

    assert_equal "set", cache.decrypt("s#k")
  end

  def test_a_sink_kept_past_its_fetch_refuses_keys
    cache = remote
    kept = nil
    cache.on_fetch = ->(_, sink) { kept = sink }

    assert_nil cache.decrypt("s#k")
    bytes = +"\x09"
    assert_raises(HkdfGuard::InvalidOperationError) { kept.set_key_bytes("k", bytes) }
    assert_equal "\0", bytes
    json = +'{"k":"v"}'
    assert_raises(HkdfGuard::InvalidOperationError) { kept.set_bytes_with_json_keys(json) }
    assert_equal "\0" * 9, json
  end

  def test_json_members_are_cached_as_their_text_or_left_out
    cache = remote
    cache.on_fetch = json_fetch(<<~'JSON')
      {"text":"a\"b\\cé\n","int":3306,"real":-1.5e3,"yes":true,"no":false,
       "null":null,"object":{"x":"y"},"array":["z"],"empty":"","bad key":"x","bang!":"x","\u0041scaped":"name"}
    JSON

    assert_equal "a\"b\\cé\n", cache.decrypt("s#text")
    assert_equal "3306", cache.decrypt("s#int")
    assert_equal "-1.5e3", cache.decrypt("s#real")
    assert_equal "true", cache.decrypt("s#yes")
    assert_equal "false", cache.decrypt("s#no")
    assert_equal "name", cache.decrypt("s#Ascaped")
    %w[null object array empty x].each { |key| assert_nil cache.decrypt("s##{key}"), key }
  end

  def test_a_value_that_isnt_one_json_object_is_cached_whole_only
    ["plain text", '["a","b"]', '"a json string"', "42", '{"k":"unterminated', '{"k":"v"} trailing',
     '{"k":"v"}{"k":"w"}', "{\"k\":\"v\", // a comment\n\"j\":\"w\"}", '{"k":"\ud800"}'].each do |value|
      cache = remote
      cache.on_fetch = json_fetch(value)

      assert_equal value, cache.decrypt("s")
      assert_nil cache.decrypt("s#k")
      assert_nil cache.decrypt("s#a")
    end
  end

  def test_a_json_object_with_whitespace_around_is_split
    cache = remote
    cache.on_fetch = json_fetch("  \r\n{\"k\":\"v\"}\n  ")

    assert_equal "v", cache.decrypt("s#k")
  end

  def test_a_duplicated_key_is_refused_without_naming_it_and_nothing_is_cached
    cache = remote(miss_lifetime: 0)
    cache.on_fetch = json_fetch('{"dup-key-name":"a","other":"b","dup-key-name":"c"}')
    error = assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("s#other") }

    refute_includes error.message, "dup-key-name"
    cache.on_fetch = nil

    assert_nil cache.decrypt("s")
  end

  def test_set_bytes_with_json_keys_wipes_what_its_given
    cache = remote
    given = +'{"k":"v"}'
    cache.on_fetch = ->(_, sink) { sink.set_bytes_with_json_keys(given) }

    assert_equal "v", cache.decrypt("s#k")
    assert_equal "\0" * 9, given
  end

  def test_a_secret_buffer_with_json_keys_is_read_and_wiped
    cache = remote
    buffer = HkdfGuard::SecretBuffer.from(+'{"k":"v"}')
    cache.on_fetch = ->(_, sink) { sink.set_bytes_with_json_keys(buffer) }

    assert_equal "v", cache.decrypt("s#k")
    assert_predicate buffer, :zero?
  end

  def test_an_empty_value_with_json_keys_is_missing
    cache = remote
    cache.on_fetch = json_fetch("")

    assert_nil cache.decrypt("s")
  end
end
