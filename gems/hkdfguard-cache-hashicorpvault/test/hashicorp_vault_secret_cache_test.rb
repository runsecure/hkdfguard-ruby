# frozen_string_literal: true

require "test_helper"

class HashiCorpVaultSecretCacheTest < Minitest::Test
  include HkdfGuardTest::NameWithheld

  C = HkdfGuard::Cache
  V = HkdfGuard::Integration::HashiCorpVault
  Certs = HkdfGuardTest::Certificates
  TOKEN = "hvs.cache-test-token"

  # Hands over whatever it is given, counting the times it is asked.
  class Provider
    include V::VaultTokenProvider

    attr_reader :asked

    def initialize(token = nil, &block)
      @token = token
      @block = block
      @asked = 0
    end

    def token
      @asked += 1
      @block ? @block.call : @token
    end
  end

  def setup
    @ring = HkdfGuardTest::Secrets.ring
    @protector = @ring.create_protector(C::HashiCorpVaultSecretCache::TOKEN_PURPOSE)
    @provider = Provider.new(@protector.encrypt(+TOKEN))
    @vaults = []
  end

  def teardown
    @vaults.each(&:close)
  end

  def vault(**options)
    HkdfGuardTest::FakeVault.new(**options).tap { |fake| @vaults << fake }
  end

  def options(**settings) = C::HashiCorpVaultSecretCacheOptions.new(retry_delay: 0, **settings)

  def cache(fake, provider: @provider, options: options(), **settings)
    C::HashiCorpVaultSecretCache.new(fake.address, provider, @protector, @ring, options, **settings)
  end

  def kv2(data) = { "data" => { "data" => data, "metadata" => { "version" => 3 } } }

  def test_reads_every_key_of_a_kv2_secret_once
    fake = vault.json("GET", "/v1/secret/data/myapp/db", kv2("value" => "dflt", "password" => "p@ss", "port" => 5432,
                                                             "tls" => true, "nested" => { "x" => 1 }, "none" => nil))
    cache = cache(fake)

    assert_equal "dflt", cache.decrypt("myapp/db")
    assert_equal "p@ss", cache.decrypt("myapp/db#password")
    assert_equal "5432", cache.decrypt("myapp/db#port")
    assert_equal "true", cache.decrypt("myapp/db#tls")
    assert_equal 1, fake.received.size
    assert_equal 1, @provider.asked
    # A key the secret doesn't hold isn't cached: its first lookup reads the secret again, and the miss
    # is remembered.
    assert_nil cache.decrypt("myapp/db#nested")
    assert_nil cache.decrypt("myapp/db#none")
    assert_nil cache.decrypt("myapp/db#missing")
    assert_nil cache.decrypt("myapp/db#missing")
    assert_equal 4, fake.received.size
    request = fake.received.first

    assert_equal "/v1/secret/data/myapp/db", request.target
    assert_equal TOKEN, request["x-vault-token"]
    assert_equal "true", request["x-vault-request"]
    assert_nil request["x-vault-namespace"]
    secret = cache.decrypt_bytes("myapp/db#password")

    assert_equal "p@ss", secret.read
    secret.close

    assert_operator cache.max_decrypted_length("myapp/db#password"), :>=, 4
  end

  def test_kv1_in_a_namespace_with_another_mount_and_default_key
    fake = vault.json("GET", "/v1/kv/team-a/app", { "data" => { "api-key" => "k1", "value" => "v" } })
    cache = cache(fake, options: options(mount_path: "kv/team-a", kv_version: C::VaultKvVersion::V1,
                                         default_key: "api-key", namespace: "team/prod"))

    assert_equal "k1", cache.decrypt("app")
    assert_equal "v", cache.decrypt("app#value")
    assert_equal "team/prod", fake.received.first["x-vault-namespace"]
  end

  def test_a_missing_secret_is_missing_and_remembered
    fake = vault
    fake.on("GET", "/v1/secret/data/deleted") do
      [404, {}, JSON.generate("data" => { "data" => nil, "metadata" => { "version" => 2 } })]
    end
    cache = cache(fake)

    assert_nil cache.decrypt("absent")
    assert_nil cache.decrypt("absent")
    assert_nil cache.decrypt("deleted")
    assert_equal 2, fake.received.size
  end

  def test_names_that_arent_paths_are_never_fetched
    fake = vault
    cache = cache(fake)

    ["ConnectionStrings:Admin", "a//b", "../x", "Has!Bang", "a" * 513, "x#bad key", "x#!"].each do |name|
      assert_nil cache.decrypt(name), name
    end
    assert_empty fake.received
    assert C::HashiCorpVaultSecretCache.valid_secret_name?("a" * 512)
    refute C::HashiCorpVaultSecretCache.valid_secret_name?("")
    refute C::HashiCorpVaultSecretCache.valid_secret_name?(nil)
  end

  def test_refusals_carry_vaults_status_and_errors
    fake = vault.json("GET", "/v1/secret/data/payroll", { "errors" => ["permission denied", "x"] }, status: 403)
    fake.json("GET", "/v1/secret/data/nomount", { "errors" => ["no handler for route"] }, status: 404)
    fake.on("GET", "/v1/secret/data/proxy") { [404, {}, "<html>not found</html>"] }
    fake.json("GET", "/v1/secret/data/bad", {}, status: 400)
    cache = cache(fake)

    error = assert_raises(V::HttpRequestError) { cache.decrypt("payroll") }

    assert_equal "Vault refused to read a secret: 403 Forbidden: permission denied; x", error.message
    assert_equal 403, error.status_code
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_equal "Vault refused to read 'nomount': 404 Not Found: no handler for route",
                   assert_raises(V::HttpRequestError) { cache.decrypt("nomount") }.message
      assert_equal "Vault refused to read 'proxy': 404 Not Found",
                   assert_raises(V::HttpRequestError) { cache.decrypt("proxy") }.message
    end
    assert_equal "Vault refused to read a secret: 400 Bad Request",
                 assert_raises(V::HttpRequestError) { cache.decrypt("bad") }.message
    assert_equal 4, fake.received.size
  end

  def test_a_404_that_isnt_vaults_is_an_error_not_a_missing_secret
    long = JSON.generate("errors" => [], "x" => "a" * V::VaultHttp::MAX_ERROR_BODY_BYTES)
    ["{}", '{"message":"no route"}', '{"data":{}}', '{"data":null,"metadata":{}}', "", "not found", long].each do |body|
      fake = vault
      fake.on("GET", "/v1/secret/data/app") { [404, {}, body] }

      error = assert_raises(V::HttpRequestError, body[0, 40]) { cache(fake).decrypt("app") }
      assert_equal "Vault refused to read a secret: 404 Not Found", error.message
    end
  end

  def test_a_refusal_is_one_line_whatever_vault_answers
    fake = vault.json("GET", "/v1/secret/data/x", { "errors" => ["no\r\nFATAL forged\e[2J"] }, status: 403)
    cache = cache(fake)

    error = assert_raises(V::HttpRequestError) { cache.decrypt("x") }
    assert_match(/no\?\?FATAL forged\?\[2J\z/, error.message)
  end

  def test_vaults_errors_are_told_without_the_secrets_name
    fake = vault.json("GET", "/v1/secret/data/Payroll", { "errors" => ["1 error: secret/data/payroll denied"] },
                      status: 403)

    assert_equal "Vault refused to read a secret: 403 Forbidden: 1 error: secret/data/[name withheld] denied",
                 assert_raises(V::HttpRequestError) { cache(fake).decrypt("Payroll") }.message
  end

  def test_retries_transient_failures
    attempts = 0
    fake = vault.on("GET", "/v1/secret/data/flaky") do
      attempts += 1
      attempts < 3 ? [503, {}, '{"errors":["Vault is sealed"]}'] : [200, {}, JSON.generate(kv2("value" => "ok"))]
    end
    cache = cache(fake)

    assert_equal "ok", cache.decrypt("flaky")
    assert_equal 3, attempts
    assert_equal 1, @provider.asked
  end

  def test_gives_up_after_retry_count
    fake = vault.json("GET", "/v1/secret/data/down", { "errors" => ["sealed"] }, status: 503)
    cache = cache(fake)

    error = assert_raises(V::HttpRequestError) { cache.decrypt("down") }

    assert_equal 503, error.status_code
    assert_equal 4, fake.received.size
  end

  def test_a_lost_connection_is_retried
    attempts = 0
    fake = vault.on("GET", "/v1/secret/data/cut") do
      attempts += 1
      attempts == 1 ? :close : [200, {}, JSON.generate(kv2("value" => "ok"))]
    end

    assert_equal "ok", cache(fake).decrypt("cut")
  end

  def test_each_attempt_has_its_own_timeout
    attempts = 0
    fake = vault.on("GET", "/v1/secret/data/slow") do
      attempts += 1
      attempts == 1 ? :hang : [200, {}, JSON.generate(kv2("value" => "ok"))]
    end

    assert_equal "ok", cache(fake, options: options(timeout: 0.3)).decrypt("slow")
    assert_equal 2, attempts
  end

  def test_a_static_token_outlives_the_key_it_was_protected_under
    @ring = HkdfGuardTest::Secrets.retiring_ring
    @protector = @ring.create_protector(C::HashiCorpVaultSecretCache::TOKEN_PURPOSE)
    fake = vault
    %w[a b].each { |name| fake.json("GET", "/v1/secret/data/#{name}", kv2("value" => name)) }
    # Protected without the ring: the cache keeps it current.
    cache = cache(fake, provider: V::StaticVaultToken.protect(@protector, +TOKEN))

    assert_equal "a", cache.decrypt("a")
    2.times { HkdfGuardTest::Secrets.rotate(@ring) }

    refute_includes @ring.versions, 1
    assert_equal "b", cache.decrypt("b")
    assert_equal TOKEN, fake.received.last["x-vault-token"]
  end

  def test_another_providers_token_under_a_retired_key_is_refused_naming_the_cause
    @ring = HkdfGuardTest::Secrets.retiring_ring
    @protector = @ring.create_protector(C::HashiCorpVaultSecretCache::TOKEN_PURPOSE)
    fake = vault
    cache = cache(fake, provider: Provider.new(@protector.encrypt(+TOKEN)))
    2.times { HkdfGuardTest::Secrets.rotate(@ring) }
    error = assert_raises(HkdfGuard::InvalidOperationError) { cache.decrypt("x") }

    assert_match(/no longer holds/, error.message)
    assert_empty fake.received
  end

  def test_a_token_that_isnt_protected_is_refused_without_a_request
    fake = vault
    cache = cache(fake, provider: Provider.new(TOKEN))

    error = assert_raises(HkdfGuard::InvalidOperationError) { cache.decrypt("x") }

    assert_match(/isn't protected by the token protector/, error.message)
    refute_includes error.message, TOKEN
    assert_empty fake.received
  end

  def test_a_token_providers_failure_propagates_unretried
    provider = Provider.new { raise IOError, "login failed" }
    fake = vault

    assert_equal "login failed", assert_raises(IOError) { cache(fake, provider: provider).decrypt("x") }.message
    assert_equal 1, provider.asked
    assert_empty fake.received
  end

  def test_a_body_that_isnt_a_secret_is_refused
    fake = vault.on("GET", "/v1/secret/data/html") { [200, {}, "<html>"] }
    fake.on("GET", "/v1/secret/data/huge") { [200, {}, %({"data":{"data":{"value":"#{'x' * C::SecretJsonBody::MAX_BODY_LENGTH}"}}})] }
    cache = cache(fake)

    assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("html") }
    assert_match(/1048576 bytes or more/, assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("huge") }.message)
    assert_equal 2, fake.received.size
  end

  # Reported missing, a collection would go on to answer with a later source's value.
  def test_a_success_without_vaults_envelope_is_an_error_not_a_missing_secret
    bodies = [{}, { "data" => nil }, { "data" => {} }, { "data" => { "data" => { "value" => "v" } } }, { "ok" => true }]
    fake = vault
    bodies.each_with_index { |body, index| fake.json("GET", "/v1/secret/data/app#{index}", body) }
    fallback = C::ProtectedCache.new(@ring)
    bodies.each_index do |index|
      fallback.add("app#{index}", +"another source's")
      collection = C::ProtectedCacheCollection.new.add(cache(fake)).add(fallback)
      error = assert_raises(HkdfGuard::InvalidDataError) { collection.decrypt("app#{index}") }

      assert_equal "The response body has no 'data.metadata' object.", error.message
    end
    assert_equal bodies.size, fake.received.size
  end

  def test_a_kv1_success_without_a_data_object_is_an_error
    fake = vault.json("GET", "/v1/secret/app", { "data" => nil })
    fake.json("GET", "/v1/secret/empty", { "data" => {} })
    cache = cache(fake, options: options(kv_version: C::VaultKvVersion::V1))

    assert_equal "The response body has no 'data' object.",
                 assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("app") }.message
    assert_nil cache.decrypt("empty")
  end

  def test_a_kv2_secret_with_metadata_and_no_data_is_missing
    fake = vault.json("GET", "/v1/secret/data/app", kv2(nil))

    assert_nil cache(fake).decrypt("app")
  end

  def test_a_response_body_is_wiped_whatever_its_answer
    bodies = []
    transport = lambda do |*, **|
      body = %({"data":{"data":{"value":"#{'s' * C::SecretJsonBody::MAX_BODY_LENGTH}"}}})
      bodies << body
      HkdfGuard::Integration::HashiCorpVault::HttpTransport::Response.new(status: 200, reason: "OK", body: body)
    end
    cache = cache(vault)

    cache.instance_variable_get(:@transport).stub(:request, transport) do
      assert_raises(HkdfGuard::InvalidDataError) { cache.decrypt("huge") }
    end
    assert_equal 1, bodies.size
    assert_equal "\0" * bodies.first.bytesize, bodies.first.b
  end

  def test_over_tls
    fake = vault(ssl_context: HkdfGuardTest::FakeVault.ssl_context(Certs.server))
    fake.json("GET", "/v1/secret/data/app", kv2("value" => "over tls"))
    tls = V::VaultTlsOptions.new(server_certificate_pem: Certs.ca.pem)

    assert_equal "over tls", cache(fake, options: options(tls: tls)).decrypt("app")
    assert_raises(V::HttpRequestError) { cache(fake).decrypt("app") }
  end

  def test_logs_and_measures_as_a_remote_secret_cache
    fake = vault.json("GET", "/v1/secret/data/denied", { "errors" => ["permission denied"] }, status: 403)
    logger = HkdfGuardTest::RecordingLogger.new

    assert_raises(V::HttpRequestError) { cache(fake, logger: logger).decrypt("denied") }
    assert_includes logger.event_ids, 2
  end

  # L12 (second review): the transport's own failures quote the request path, which ends in the name.
  def test_an_unreachable_vault_is_logged_without_the_name
    fake = vault
    fake.close
    logger = HkdfGuardTest::RecordingLogger.new
    HkdfGuardTest::RecordingTracerProvider.record do |tracer|
      error = assert_raises(V::HttpRequestError) { cache(fake, logger: logger).decrypt("PROD-DB-ADMIN") }

      assert_includes error.message, "/v1/secret/data/[name withheld]"
      assert_nil error.cause
      assert_name_withheld("PROD-DB-ADMIN", logger, tracer)
    end
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      error = assert_raises(V::HttpRequestError) { cache(fake).decrypt("PROD-DB-ADMIN") }

      assert_includes error.message, "/v1/secret/data/PROD-DB-ADMIN"
    end
  end

  # Reported missing, a collection would go on to answer with a later source's value.
  def test_a_kv1_path_that_may_be_a_namespaces_own_api_is_refused_before_the_token_is_asked_for
    fake = vault.json("GET", "/v1/admin/sys/x", { "data" => { "value" => "v" } })
    v1 = { mount_path: "admin", kv_version: C::VaultKvVersion::V1 }

    %w[sys/x team/Auth/token identity].each do |name|
      assert_raises(ArgumentError, name) { cache(fake, options: options(**v1)).decrypt(name) }
    end
    assert_empty fake.received
    assert_equal 0, @provider.asked
    assert_equal "v", cache(fake, options: options(**v1, allow_reserved_mount_segments: true)).decrypt("sys/x")
    fake.json("GET", "/v1/secret/data/sys/x", kv2("value" => "v2"))

    assert_equal "v2", cache(fake).decrypt("sys/x")
  end

  def test_defaults
    options = C::HashiCorpVaultSecretCacheOptions.new

    assert_equal ["secret", 2, "value", nil, 30, 3, 0.2, nil],
                 [options.mount_path, options.kv_version, options.default_key, options.namespace, options.timeout,
                  options.retry_count, options.retry_delay, options.tls]
    assert_equal [3, 10, 10], [C::HashiCorpVaultSecretCacheOptions::MIN_RETRY_COUNT,
                               C::HashiCorpVaultSecretCacheOptions::MAX_RETRY_COUNT,
                               C::HashiCorpVaultSecretCacheOptions::MAX_RETRY_DELAY]
    fake = vault.json("GET", "/v1/secret/data/app", kv2("value" => "v"))

    assert_equal "v", C::HashiCorpVaultSecretCache.new(fake.address, @provider, @protector, @ring).decrypt("app")
  end

  def test_constructor_refusals
    fake = vault
    refusal = lambda do |provider: @provider, protector: @protector, address: fake.address, **settings|
      assert_raises(ArgumentError) do
        C::HashiCorpVaultSecretCache.new(address, provider, protector, @ring, options(**settings))
      end.message
    end

    assert_equal "A token provider is required.", refusal.call(provider: nil)
    assert_equal "A token protector is required.", refusal.call(protector: nil)
    assert_match(/must be https/, refusal.call(address: "http://vault.example.com"))
    assert_match(/must be https: require_https is set/, refusal.call(require_https: true))
    assert_match(/has the segment 'sys'/, refusal.call(mount_path: "sys"))
    assert_match(/has the segment 'sys'/, refusal.call(mount_path: "admin/sys"))
    assert_match(/has the segment 'sys'/, refusal.call(mount_path: "sys", allow_reserved_mount_segments: true))
    assert C::HashiCorpVaultSecretCache.new(fake.address, @provider, @protector, @ring,
                                            options(mount_path: "team/sys", allow_reserved_mount_segments: true))
    assert_equal "require_https must be true or false, not a String.", refusal.call(require_https: "false")
    assert_equal "allow_reserved_mount_segments must be true or false, not a NilClass.",
                 refusal.call(allow_reserved_mount_segments: nil)
    assert_equal "The mount path 'a b' isn't a Vault path.", refusal.call(mount_path: "a b")
    assert_equal "RetryCount must be 3-10.", refusal.call(retry_count: 1)
    assert_equal "The default key 'a b' isn't a key: 1-256 printable ASCII characters other than space, '!' and '#'.",
                 refusal.call(default_key: "a b")
    assert_equal "The KV version must be V1 or V2.", refusal.call(kv_version: 3)
    assert_match(/holds no PEM-encoded certificate/,
                 refusal.call(tls: V::VaultTlsOptions.new(server_certificate_pem: "x")))
    assert_raises(ArgumentError) { C::HashiCorpVaultSecretCache.new(fake.address, @provider, @protector, nil) }
  end
end
