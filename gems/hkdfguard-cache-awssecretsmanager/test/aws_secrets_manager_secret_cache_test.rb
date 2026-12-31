# frozen_string_literal: true

require "test_helper"

class AwsSecretsManagerSecretCacheTest < Minitest::Test
  C = HkdfGuard::Cache
  Cache = C::AwsSecretsManagerSecretCache
  STATIC = Aws::Credentials.new("id", "secret")

  def setup
    @ring = HkdfGuardTest::Secrets.ring
  end

  def cache(**) = Cache.new(@ring, { region: "us-east-1", stub_responses: true }, **)

  # Stubs each GetSecretValue answer in turn: a Hash is a 200 with its JSON, a String a raw 200 body,
  # an [error code, message] pair a 400 with AWS's JSON error.
  def answer(cache, *bodies)
    stubs = bodies.map do |body|
      case body
      when Hash then http(200, JSON.generate(body))
      when String then http(200, body)
      else http(400, JSON.generate("__type" => body[0], "message" => body[1]))
      end
    end
    cache.client.stub_responses(:get_secret_value, *stubs)
    cache
  end

  def http(status, body)
    { status_code: status, headers: { "content-type" => "application/x-amz-json-1.1" }, body: body }
  end

  def calls(cache) = cache.client.api_requests.count { |r| r[:operation_name] == :get_secret_value }

  # The body the SDK's parser was given for the first request.
  def parsed_body(cache) = cache.client.api_requests.first[:context].http_response.body.string

  def test_a_secret_string_is_fetched_once_and_the_sdk_sees_it_blanked
    cache = answer(cache(), { "Name" => "prod/db", "SecretString" => "s3cret", "VersionId" => "v1" })

    assert_equal "s3cret", cache.decrypt("prod/db")
    assert_equal "s3cret", cache.decrypt("prod/db")
    assert_equal 1, calls(cache)
    assert_equal({ secret_id: "prod/db" }, cache.client.api_requests.first[:params])
    assert_equal({ "Name" => "prod/db", "SecretString" => "", "VersionId" => "v1" }, JSON.parse(parsed_body(cache)))
    assert_operator cache.max_decrypted_length("prod/db"), :>=, 6
  end

  def test_a_key_value_secret_is_cached_whole_and_by_key_from_one_call
    value = '{"username":"app","password":"p\u00e4ss","port":5432}'
    cache = answer(cache(), { "Name" => "prod/app", "SecretString" => value })

    assert_equal "p\u00e4ss", cache.decrypt("prod/app#password")
    assert_equal "5432", cache.decrypt("prod/app#port")
    assert_equal value, cache.decrypt("prod/app")
    assert_nil cache.decrypt("prod/app#missing")
    assert_equal 2, calls(cache)
  end

  def test_escapes_are_unescaped_exactly
    cache = answer(cache(), '{"Name":"n","SecretString":"a\\"b\\\\c\\u00e9\\n"}')

    assert_equal "a\"b\\c\u00e9\n", cache.decrypt("n")
  end

  def test_a_binary_secret_is_cached_as_its_bytes_and_never_split
    bytes = "\x00\xFF{\"k\":\"v\"}".b
    cache = answer(cache(), { "Name" => "bin", "SecretBinary" => [bytes].pack("m0") })

    assert_equal bytes, cache.decrypt_bytes("bin").read
    assert_nil cache.decrypt("bin#k")
  end

  def test_a_large_secret_round_trips
    value = "z" * 65_536
    cache = answer(cache(), { "Name" => "big", "SecretString" => value })

    assert_equal value, cache.decrypt("big")
  end

  def test_a_missing_or_empty_secret_is_missing_and_remembered
    cache = answer(cache(), %w[ResourceNotFoundException nope], { "Name" => "empty", "SecretString" => "" })

    assert_nil cache.decrypt("absent")
    assert_nil cache.decrypt("absent")
    assert_nil cache.decrypt("empty")
    assert_equal 2, calls(cache)
  end

  def test_a_response_that_cant_be_trusted_is_refused
    ['{"Name":"n","SecretString":"a","SecretBinary":"Yg=="}', '{"Name":"n","SecretBinary":"not base64!"}',
     "not json"].each do |body|
      assert_raises(HkdfGuard::InvalidDataError, body) { answer(cache, body).decrypt("n") }
    end
  end

  def test_a_response_for_another_secret_is_refused_and_nothing_is_cached
    [{ "Name" => "other" }, { "Name" => "ITEM" }, {}].each do |answered|
      cache = answer(cache(), answered.merge("SecretString" => "not-items-value"), { "Name" => "item",
                                                                                     "SecretString" => "v" })

      error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
        assert_raises(HkdfGuard::CryptographicError) { cache.decrypt("item") }
      end

      assert_equal "Secrets Manager answered a request for secret 'item' with '#{answered['Name']}'.", error.message
      assert_equal "v", cache.decrypt("item")
    end
    cache = answer(cache(), { "Name" => "other", "SecretString" => "x" })

    assert_equal "Secrets Manager answered a request for a secret with another secret's name.",
                 assert_raises(HkdfGuard::CryptographicError) { cache.decrypt("item") }.message
  end

  def test_names_secrets_manager_cant_hold_are_missing_without_a_call
    cache = cache()

    ["", "ConnectionStrings:Admin", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf",
     "has space", "caf\u00e9", "bang!", "a" * 513, "x\n"].each do |name|
      assert_nil cache.decrypt(name), name
    end

    assert_equal 0, calls(cache)
    assert Cache.valid_secret_name?("aZ09/_+=.@-#{'a' * 501}")
    refute Cache.valid_secret_name?(nil)
  end

  def test_names_differing_only_in_case_are_different_secrets
    cache = answer(cache(), { "Name" => "Db", "SecretString" => "upper" },
                   { "Name" => "db", "SecretString" => "lower" })

    assert_equal "upper", cache.decrypt("Db")
    assert_equal "lower", cache.decrypt("db")
    assert_equal 2, calls(cache)
  end

  def test_an_aws_failure_propagates_and_is_retried_on_the_next_lookup
    logger = HkdfGuardTest::RecordingLogger.new
    cache = answer(cache(logger: logger), %w[AccessDeniedException denied], { "Name" => "x", "SecretString" => "v" })

    error = assert_raises(Aws::SecretsManager::Errors::ServiceError) { cache.decrypt("x") }

    assert_equal "AccessDeniedException", error.code
    assert_includes logger.event_ids, 2
    assert_equal "v", cache.decrypt("x")
  end

  # P-2: AWS's message names the secret, and a failed fetch is logged and recorded on its span.
  def test_an_aws_failure_names_the_secret_only_with_sensitive_logging_on
    denied = ["AccessDeniedException", "not authorized to perform: secretsmanager:GetSecretValue on resource: Prod/Db"]
    logger = HkdfGuardTest::RecordingLogger.new
    cache = answer(cache(logger: logger), denied, denied)

    error = assert_raises(Aws::SecretsManager::Errors::AccessDeniedException) { cache.decrypt("prod/db") }

    assert_equal "AccessDeniedException", error.code
    assert_equal "not authorized to perform: secretsmanager:GetSecretValue on resource: [name withheld]", error.message
    refute_match(%r{prod/db}i, logger.entries.map { |entry| entry.message.to_s }.join("\n"))
    refute_match(%r{prod/db}i, error.full_message(highlight: false))

    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      error = assert_raises(Aws::SecretsManager::Errors::ServiceError) { cache.decrypt("prod/db") }

      assert_includes error.message, "Prod/Db"
    end
  end

  def test_a_credential_failure_propagates
    failing = Class.new do
      include Aws::CredentialProvider

      def credentials = raise(Aws::Errors::MissingCredentialsError, "no credentials here")
      def set? = true
    end
    cache = Cache.new(@ring, { region: "us-east-1", credentials: failing.new, endpoint: "https://127.0.0.1:9",
                               retry_limit: 0 })

    assert_raises(Aws::Errors::MissingCredentialsError) { cache.decrypt("x") }
  end

  def test_other_operations_on_the_client_pass_through
    cache = cache()
    cache.client.stub_responses(:describe_secret, { name: "d" })

    assert_equal "d", cache.client.describe_secret(secret_id: "d").name
    refute(Aws::SecretsManager::Client.new(region: "us-east-1", stub_responses: true).handlers.entries.any? do |entry|
      entry.handler_class == Cache::SecretCapture::Handler
    end)
  end

  def test_a_client_that_would_print_bodies_is_refused_and_the_defaults_make_no_call
    options = { region: "us-east-1", credentials: STATIC, http_wire_trace: true }
    error = assert_raises(ArgumentError) { Cache.new(@ring, options) }

    assert_equal "http_wire_trace would print every secret's value; turn it off for this client.", error.message
    assert_raises(ArgumentError) { Cache.new(nil, { region: "us-east-1", credentials: STATIC }) }
    assert_equal 0, calls(cache)
  end

  def test_a_client_that_would_send_secrets_unprotected_is_refused
    make = ->(**options) { Cache.new(@ring, { region: "us-east-1", credentials: STATIC }.merge(options)) }

    [false, nil].each do |off|
      error = assert_raises(ArgumentError) { make.call(ssl_verify_peer: off) }
      assert_match(/\Assl_verify_peer is off/, error.message)
    end
    %w[http://secretsmanager.us-east-1.amazonaws.com http://10.0.0.1:4566 http://localhost.example.com].each do |plain|
      error = assert_raises(ArgumentError, plain) { make.call(endpoint: plain) }
      assert_equal "The Secrets Manager endpoint must be https; http is allowed only on a loopback address (a local " \
                   "emulator), since every answer carries a secret.", error.message
    end
    %w[http://127.0.0.1:4566 http://[::1]:4566 http://LOCALHOST:4566 https://vpce.example.com].each do |allowed|
      assert_instance_of Cache, make.call(endpoint: allowed)
    end
  end

  def test_a_plain_http_endpoint_from_the_environment_is_refused
    saved = ENV.fetch("AWS_ENDPOINT_URL", nil)
    ENV["AWS_ENDPOINT_URL"] = "http://aws.example.com"
    assert_raises(ArgumentError) { Cache.new(@ring, { region: "us-east-1", credentials: STATIC }) }
  ensure
    ENV["AWS_ENDPOINT_URL"] = saved
  end

  # P-12: these unwind through the SDK, which rescues only StandardErrors.
  def test_a_send_cut_short_leaves_no_body_behind
    { "Timeout" => -> { Timeout.timeout(0.01) { sleep } }, "Interrupt" => -> { raise Interrupt },
      "Thread#kill" => -> { Thread.current.kill }, "throw" => -> { throw :cut } }.each do |how, cut|
      received = nil
      send = lambda do |context|
        context.http_response.body.write(+'{"Name":"n","SecretString":"s3cret"')
        received = context.http_response.body.string

        assert_includes received, "s3cret"
        cut.call
      end
      handler = Cache::SecretCapture::Handler.new(send)
      context = Seahorse::Client::RequestContext.new
      context[Cache::SecretCapture::SINK] = Object.new
      Thread.new do
        catch(:cut) { handler.call(context) }
      rescue Timeout::Error, Interrupt
        nil
      end.join

      assert_equal "\0" * 35, received, how
    end
  end

  def test_an_error_answer_is_left_for_the_sdk
    context = Seahorse::Client::RequestContext.new
    context[Cache::SecretCapture::SINK] = Object.new
    Cache::SecretCapture::Handler.new(lambda do |sent|
      sent.http_response.status_code = 400
      sent.http_response.body.write(+"denied")
    end).call(context)

    assert_equal "denied", context.http_response.body.string
  end

  def test_the_body_wipes_each_chunk_written_to_it
    body = Cache::SecretCapture::WipingBody.new(+"")
    chunk = +"secret"
    frozen = "frozen"

    body.write(chunk, frozen)

    assert_equal "secretfrozen", body.string
    assert_equal "\0" * 6, chunk
    assert_equal "frozen", frozen
  end
end
