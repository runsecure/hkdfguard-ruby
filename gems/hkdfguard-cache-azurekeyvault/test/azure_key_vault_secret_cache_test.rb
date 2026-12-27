# frozen_string_literal: true

require "test_helper"

class AzureKeyVaultSecretCacheTest < Minitest::Test
  C = HkdfGuard::Cache
  Cache = C::AzureKeyVaultSecretCache
  Store = HkdfGuardTest::FakeStore
  SCOPE = "https://vault.azure.net/.default"
  JSON_TYPE = { "Content-Type" => "application/json" }.freeze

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

  def cache(**)
    Cache.new(@server.address, @credential, @ring, scope: SCOPE, cert_store: Store.cert_store, retry_delay: 0,
                                                   **)
  end

  def secret(name, value, id_name: name, status: 200)
    body = { "value" => value, "id" => "https://v.vault.azure.net/secrets/#{id_name}/0123456789abcdef",
             "attributes" => { "enabled" => true } }
    @server.on("GET", "/secrets/#{name}") { [status, JSON_TYPE, JSON.generate(body)] }
  end

  def requests(name = nil) = @server.received.select { |r| name.nil? || r.path == "/secrets/#{name}" }

  def test_a_secret_is_read_once_with_a_bearer_token
    secret("Db-Password", "s3cret")
    cache = cache()

    assert_equal "s3cret", cache.decrypt("Db-Password")
    assert_equal "s3cret", cache.decrypt("Db-Password")
    request = requests.first

    assert_equal 1, requests.size
    assert_equal "api-version=7.5", request.query
    assert_equal ["Bearer token-1", "application/json", "hkdfguard-ruby"],
                 [request["authorization"], request["accept"], request["user-agent"]]
    assert_equal [SCOPE], @credential.scopes
  end

  def test_inspect_shows_no_token_or_secret_name
    secret("Db-Password", "s3cret")
    cache = cache()
    cache.decrypt("Db-Password")

    assert_inspect_hides cache, "token-1", "Db-Password", "s3cret"
    assert_equal "#<HkdfGuard::Cache::AzureKeyVaultSecretCache>", cache.inspect
  end

  def test_names_ignore_case_as_key_vault_does
    secret("db-password", "s3cret", id_name: "DB-Password")
    cache = cache()

    assert_equal "s3cret", cache.decrypt("db-password")
    assert_equal "s3cret", cache.decrypt("DB-PASSWORD")
    assert_equal 1, requests.size
  end

  def test_a_json_secret_is_cached_whole_and_by_key_from_one_call
    value = '{"username":"app","password":"p\u00e4ss","port":5432,"nested":{"a":1}}'
    secret("Db-Login", value)
    cache = cache()

    assert_equal "p\u00e4ss", cache.decrypt("Db-Login#password")
    assert_equal "5432", cache.decrypt("Db-Login#port")
    assert_equal value, cache.decrypt("Db-Login")
    assert_nil cache.decrypt("Db-Login#Password")
    assert_equal 2, requests.size
  end

  def test_a_large_secret_round_trips
    value = "\u00e9" * 100_000
    secret("Big", value)

    assert_equal value, cache.decrypt("Big")
  end

  def test_a_missing_or_empty_secret_is_missing_and_remembered
    @server.on("GET", "/secrets/Absent") { [404, JSON_TYPE, '{"error":{"code":"SecretNotFound","message":"no"}}'] }
    secret("Empty", "")
    cache = cache()

    assert_nil cache.decrypt("Absent")
    assert_nil cache.decrypt("absent")
    assert_nil cache.decrypt("Empty")
    assert_equal 2, requests.size
  end

  def test_a_404_that_isnt_key_vaults_is_a_failure_and_not_remembered
    answers = ["<html>404 Not Found</html>", "", '{"message":"SecretNotFound"}',
               '{"error":{"code":"ResourceNotFound","message":"No such host."}}']
    body = nil
    @server.on("GET", "/secrets/Item") { [404, JSON_TYPE, body] }
    cache = cache()
    answers.each do |answer|
      body = answer

      assert_equal 404, assert_raises(C::RemoteSecretStoreError, answer) { cache.decrypt("Item") }.status_code
    end
    secret("Item", "there")

    assert_equal "there", cache.decrypt("Item")
  end

  def test_names_key_vault_cant_hold_are_missing_without_a_call
    cache = cache()

    ["", "ConnectionStrings:Admin", "a/b", "../secrets/x", "has space", "caf\u00e9", "under_score", "a" * 128,
     "x\n"].each { |name| assert_nil cache.decrypt(name), name }

    assert_empty requests
    assert Cache.valid_secret_name?("A-z-0-9#{'a' * 120}")
    refute Cache.valid_secret_name?(:symbol)
  end

  def test_an_answer_for_another_secret_is_refused_and_nothing_is_cached
    [["Other", "Other"], ["no id", nil], ["not https", "http://v/secrets/Item/1"]].each do |label, id|
      body = { "value" => "not-items-value" }
      body["id"] = id.start_with?("http") ? id : "https://v.vault.azure.net/secrets/#{id}/1" if id
      @server.on("GET", "/secrets/Item") { [200, JSON_TYPE, JSON.generate(body)] }

      error = assert_raises(HkdfGuard::CryptographicError, label) { cache.decrypt("Item") }

      assert_equal "Key Vault answered a request for a secret with another secret's name.", error.message
      error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
        assert_raises(HkdfGuard::CryptographicError, label) { cache.decrypt("Item") }
      end

      assert_match(/\AKey Vault answered a request for secret 'Item' with '(Other)?'\.\z/, error.message)
    end
    secret("Item", "v")

    assert_equal "v", cache.decrypt("Item")
  end

  def test_a_body_that_isnt_a_secret_is_refused
    ["[]", "not json", '{"Value":"a","id":"https://v/secrets/Bad/1"}', '{"value":"a","value":"b"}'].each do |body|
      @server.on("GET", "/secrets/Bad") { [200, JSON_TYPE, body] }

      assert_raises(HkdfGuard::InvalidDataError, body) { cache.decrypt("Bad") }
    end
    @server.on("GET", "/secrets/Huge") { [200, JSON_TYPE, "x" * C::SecretJsonBody::MAX_BODY_LENGTH] }

    assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("Huge") }
  end

  def test_refusals_carry_key_vaults_status_and_code_and_are_retried_on_the_next_lookup
    logger = HkdfGuardTest::RecordingLogger.new
    @server.on("GET", "/secrets/Locked") do
      [403, JSON_TYPE, '{"error":{"code":"Forbidden","message":"Caller can not read secret locked."}}']
    end
    cache = cache(logger: logger)

    error = assert_raises(C::RemoteSecretStoreError) { cache.decrypt("Locked") }

    assert_equal "Key Vault refused a secret: 403 Forbidden (Forbidden: Caller can not read secret " \
                 "[name withheld].).", error.message
    assert_equal [403, "Forbidden"], [error.status_code, error.error_code]
    assert_includes logger.event_ids, 2
    refute_match(/locked/i, logger.entries.join("\n"))
    error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_raises(C::RemoteSecretStoreError) { cache.decrypt("Locked") }
    end

    assert_equal "Key Vault refused secret 'Locked': 403 Forbidden (Forbidden: Caller can not read secret locked.).",
                 error.message
    secret("Locked", "open")

    assert_equal "open", cache.decrypt("Locked")
    assert_equal 3, requests.size
  end

  def test_transient_failures_are_retried
    answers = [[503, {}, ""], [429, { "Retry-After" => "0" }, ""]]
    body = JSON.generate("value" => "v", "id" => "https://v.vault.azure.net/secrets/Busy/1")
    @server.on("GET", "/secrets/Busy") { answers.shift || [200, JSON_TYPE, body] }

    assert_equal "v", cache.decrypt("Busy")
    assert_equal 3, requests.size
  end

  def test_a_credential_failure_propagates_without_a_request
    failing = Object.new
    def failing.token(_scope) = raise(C::AzureCredentialError, "not signed in")

    cache = Cache.new(@server.address, failing, @ring, scope: SCOPE, cert_store: Store.cert_store)

    error = assert_raises(C::AzureCredentialError) { cache.decrypt("X") }

    assert_equal "not signed in", error.message
    assert_empty requests
  end

  def test_an_unreachable_or_untrusted_vault_is_a_store_failure
    secret("X", "v")
    untrusted = Cache.new(@server.address, @credential, @ring, scope: SCOPE, retries: 0)

    assert_raises(C::RemoteSecretStoreError) { untrusted.decrypt("X") }
    @server.close

    error = assert_raises(C::RemoteSecretStoreError) { cache(retries: 0).decrypt("X") }

    assert_match %r{\AGET https://127\.0\.0\.1 failed: }, error.message
    assert_nil error.status_code
  end

  def test_the_scope_defaults_to_the_vaults_cloud
    {
      "https://my-vault.vault.azure.net/" => "https://vault.azure.net/.default",
      "https://my-vault.vault.azure.cn" => "https://vault.azure.cn/.default",
      "https://my-vault.vault.usgovcloudapi.net:443" => "https://vault.usgovcloudapi.net/.default"
    }.each do |address, scope|
      cache = Cache.new(address, @credential, @ring)

      assert_equal [scope, URI(address).host], [cache.scope, cache.vault_uri.host]
    end
  end

  def test_constructor_refusals
    assert_raises(ArgumentError) { Cache.new("https://localhost", @credential, @ring) }
    assert_raises(ArgumentError) { Cache.new("http://v.vault.azure.net", @credential, @ring) }
    assert_raises(ArgumentError) { Cache.new("https://v.vault.azure.net", Object.new, @ring) }
    assert_raises(ArgumentError) { Cache.new("https://v.vault.azure.net", @credential, nil) }
    assert_raises(ArgumentError) { Cache.new("https://v.vault.azure.net", @credential, @ring, timeout: 0) }
  end
end
