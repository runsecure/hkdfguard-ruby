# frozen_string_literal: true

require "test_helper"

class GoogleSecretManagerSecretCacheTest < Minitest::Test
  C = HkdfGuard::Cache
  Cache = C::GoogleSecretManagerSecretCache
  Store = HkdfGuardTest::FakeStore
  JSON_TYPE = { "Content-Type" => "application/json" }.freeze
  PROJECT = "my-project"

  # Gives "token-N" for the Nth request, recording each scope asked for.
  class Credential
    attr_reader :scopes

    def initialize = @scopes = []

    def token(scope)
      @scopes << scope
      "token-#{@scopes.size}"
    end
  end

  def setup
    @ring = HkdfGuardTest::Secrets.ring
    @server = Store.start
    @credential = Credential.new
  end

  def teardown = @server.close

  def cache(credential: @credential, **)
    Cache.new(PROJECT, credential, @ring, endpoint: @server.address, cert_store: Store.cert_store, retry_delay: 0,
                                          **)
  end

  def path(name) = "/v1/projects/#{PROJECT}/secrets/#{name}/versions/latest:access"

  def answer(name, body, status: 200)
    @server.on("GET", path(name)) { [status, JSON_TYPE, body.is_a?(String) ? body : JSON.generate(body)] }
  end

  def version(name, payload, answered: name, crc: :right, version: 3)
    data = { "data" => [payload].pack("m0") }
    data["dataCrc32c"] = (crc == :right ? C::Crc32c.checksum(payload) : crc).to_s if crc
    answer(name, { "name" => "projects/123456789/secrets/#{answered}/versions/#{version}", "payload" => data })
  end

  def requests = @server.received

  def test_the_latest_version_is_read_once_with_a_bearer_token_and_its_checksum_checked
    version("db-password", "s3cret")
    cache = cache()

    assert_equal "s3cret", cache.decrypt("db-password")
    assert_equal "s3cret", cache.decrypt("db-password")
    request = requests.first

    assert_equal 1, requests.size
    assert_equal path("db-password"), request.path
    assert_equal ["Bearer token-1", "application/json"], [request["authorization"], request["accept"]]
    assert_equal [Cache::SCOPE], @credential.scopes
    assert_equal PROJECT, cache.project_id
  end

  def test_a_json_payload_is_cached_whole_and_by_key_and_binary_bytes_survive
    value = '{"username":"app","password":"p\u00e4ss","port":5432}'
    version("db-login", value)
    version("blob", "\x00\xFF\x80binary".b)
    cache = cache()

    assert_equal "p\u00e4ss", cache.decrypt("db-login#password")
    assert_equal "5432", cache.decrypt("db-login#port")
    assert_equal value, cache.decrypt("db-login")
    assert_equal "\x00\xFF\x80binary".b, cache.decrypt_bytes("blob").read
    assert_equal 2, requests.size
  end

  def test_a_large_secret_round_trips
    value = Random.new(1).bytes(65_536)
    version("big", value)

    assert_equal value, cache.decrypt_bytes("big").read
  end

  def test_names_are_exact_as_secret_manager_matches_them
    version("Db", "upper")
    version("db", "lower")
    cache = cache()

    assert_equal "upper", cache.decrypt("Db")
    assert_equal "lower", cache.decrypt("db")
    assert_equal 2, requests.size
  end

  def test_a_missing_or_empty_secret_is_missing_and_remembered
    answer("absent", '{"error":{"code":404,"message":"Secret [x] not found.","status":"NOT_FOUND"}}', status: 404)
    answer("empty", { "name" => "projects/1/secrets/empty/versions/1", "payload" => { "dataCrc32c" => "0" } })
    answer("blank", { "name" => "projects/1/secrets/blank/versions/1", "payload" => { "data" => "" } })
    cache = cache()

    %w[absent absent empty blank].each { |name| assert_nil cache.decrypt(name), name }
    assert_equal 3, requests.size
  end

  def test_a_404_that_isnt_secret_managers_is_a_failure_and_not_remembered
    cache = cache()
    ["<html>404 Not Found</html>", "", "{}", '{"status":"NOT_FOUND"}', '{"error":"NOT_FOUND"}',
     '{"error":{"code":404,"message":"No such route."}}'].each do |body|
      answer("item", body, status: 404)

      assert_equal 404, assert_raises(C::RemoteSecretStoreError, body) { cache.decrypt("item") }.status_code
    end
    version("item", "there")

    assert_equal "there", cache.decrypt("item")
  end

  def test_names_secret_manager_cant_hold_are_missing_without_a_call
    cache = cache()

    ["", "ConnectionStrings:Admin", "a/b", "..", "has space", "caf\u00e9", "dot.ted", "a" * 256,
     "x\n"].each { |name| assert_nil cache.decrypt(name), name }

    assert_empty requests
    assert Cache.valid_secret_name?("A_z-0#{'9' * 250}")
    refute Cache.valid_secret_name?(nil)
  end

  def test_an_answer_for_another_secret_is_refused_and_nothing_is_cached
    ["projects/1/secrets/other/versions/1", "projects/1/secrets/item", "projects/1/secrets/item/versions/1/x", nil,
     7].each do |name|
      answer("item", { "name" => name, "payload" => { "data" => "dg==" } }.compact)

      error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
        assert_raises(HkdfGuard::CryptographicError, name.inspect) { cache.decrypt("item") }
      end

      assert_equal "Secret Manager answered a request for secret 'item' with '#{name}'.", error.message
    end
    assert_equal "Secret Manager answered a request for a secret with another secret's name.",
                 assert_raises(HkdfGuard::CryptographicError) { cache.decrypt("item") }.message
    version("item", "v")

    assert_equal "v", cache.decrypt("item")
  end

  def test_a_corrupted_payload_is_refused
    version("item", "value", crc: C::Crc32c.checksum("valuE"))

    error = assert_raises(HkdfGuard::CryptographicError) { cache.decrypt("item") }

    assert_equal "The payload of a secret doesn't match its CRC32C: it was corrupted in transit.", error.message
  end

  def test_a_payload_without_a_checksum_is_refused
    version("item", "value", crc: nil)

    error = assert_raises(HkdfGuard::CryptographicError) { cache.decrypt("item") }

    assert_equal "The payload of a secret came without its CRC32C, so it can't be checked for corruption in transit.",
                 error.message
  end

  def test_a_body_that_isnt_a_secret_version_is_refused
    name = "projects/1/secrets/bad/versions/1"
    ["[]", "not json", { "name" => name, "payload" => { "data" => "not base64!" } },
     { "name" => name, "payload" => { "data" => "dg==", "dataCrc32c" => "x" } },
     { "name" => name, "payload" => { "Data" => "dg==" } },
     %({"name":"#{name}","payload":{"data":"dg==","data":"dg=="}})].each do |body|
      answer("bad", body)

      assert_raises(HkdfGuard::InvalidDataError, body.to_s) { cache.decrypt("bad") }
    end
  end

  def test_refusals_carry_secret_managers_status_and_are_retried_on_the_next_lookup
    logger = HkdfGuardTest::RecordingLogger.new
    denied = "Permission 'secretmanager.versions.access' denied for resource " \
             "'projects/my-project/secrets/locked/versions/latest'."
    answer("locked", JSON.generate("error" => { "code" => 403, "message" => denied, "status" => "PERMISSION_DENIED" }),
           status: 403)
    cache = cache(logger: logger)

    error = assert_raises(C::RemoteSecretStoreError) { cache.decrypt("locked") }

    assert_equal "Secret Manager refused a secret: 403 Forbidden (PERMISSION_DENIED: #{denied.sub('locked', C::LoggedNames::WITHHELD)}).",
                 error.message
    assert_equal [403, "PERMISSION_DENIED"], [error.status_code, error.error_code]
    assert_includes logger.event_ids, 2
    refute_match(/locked/, logger.entries.join("\n"))
    error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_raises(C::RemoteSecretStoreError) { cache.decrypt("locked") }
    end

    assert_equal "Secret Manager refused secret 'locked': 403 Forbidden (PERMISSION_DENIED: #{denied}).", error.message
    version("locked", "open")

    assert_equal "open", cache.decrypt("locked")
  end

  def test_transient_failures_are_retried
    answers = [[503, {}, ""], [429, {}, ""]]
    payload = { "data" => "dg==", "dataCrc32c" => C::Crc32c.checksum("v").to_s }
    ok = JSON.generate("name" => "projects/1/secrets/busy/versions/1", "payload" => payload)
    @server.on("GET", path("busy")) { answers.shift || [200, JSON_TYPE, ok] }

    assert_equal "v", cache.decrypt("busy")
    assert_equal 3, requests.size
  end

  def test_a_googleauth_credential_is_applied
    googleauth = Object.new
    def googleauth.apply(hash) = hash.merge(authorization: "Bearer from-googleauth")
    string_keyed = Object.new
    def string_keyed.apply(hash) = hash.merge("authorization" => "Bearer string-keyed")
    version("item", "v")

    assert_equal "v", cache(credential: googleauth).decrypt("item")
    assert_equal "v", cache(credential: string_keyed).decrypt("item")
    assert_equal(["Bearer from-googleauth", "Bearer string-keyed"], requests.map { |r| r["authorization"] })
  end

  def test_a_credential_failure_propagates_without_a_request
    headless = Object.new
    def headless.apply(hash) = hash
    failing = Object.new
    def failing.token(_scope) = raise(IOError, "no credentials")

    assert_raises(ArgumentError) { cache(credential: headless).decrypt("item") }
    assert_raises(IOError) { cache(credential: failing).decrypt("item") }
    assert_empty requests
  end

  def test_an_unreachable_store_is_a_store_failure
    @server.close

    error = assert_raises(C::RemoteSecretStoreError) { cache(retries: 0).decrypt("x") }

    assert_match %r{\AGET https://127\.0\.0\.1 failed: }, error.message
  end

  def test_constructor_refusals_and_defaults
    ["", "a/b", "../x", "p?q", nil, "caf\u00e9", ".", "..", "......", "a..b..c", "my.project", "-project",
     "project-", "1project", "My-Project", "short", "p" * 31, "1" * 21, "..:my-project", "example.com:..",
     "example:my-project", "my-project\n"].each do |project|
      error = assert_raises(ArgumentError, project.inspect) { Cache.new(project, @credential, @ring) }

      assert_equal "'#{project}' isn't a Google Cloud project ID or number.", error.message
    end
    assert_raises(ArgumentError) { Cache.new(PROJECT, Object.new, @ring) }
    assert_raises(ArgumentError) { Cache.new(PROJECT, @credential, @ring, endpoint: "http://secretmanager.googleapis.com") }
    assert_raises(ArgumentError) { Cache.new(PROJECT, @credential, nil) }
    ["123456789", "example.com:my-project", "abcdef", "p#{'-9' * 14}0"].each do |project|
      assert_equal project, Cache.new(project, @credential, @ring).project_id
    end
  end

  def test_crc32c
    assert_equal 0xE3069283, C::Crc32c.checksum("123456789")
    assert_equal 0, C::Crc32c.checksum("")
    assert_equal 0x8A9136AA, C::Crc32c.checksum("\0".b * 32)
    assert_equal 0x62A8AB43, C::Crc32c.checksum("\xFF".b * 32)
  end
end
