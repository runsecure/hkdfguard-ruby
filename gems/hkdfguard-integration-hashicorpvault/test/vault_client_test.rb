# frozen_string_literal: true

require "test_helper"
require_relative "vault_client_test_case"

class VaultClientTest < Minitest::Test
  include VaultClientTestCase

  def test_reads_with_the_clients_token_and_headers
    fake = vault.on("GET", "/v1/secret/data/app") { ok("request_id" => "r1", "data" => { "data" => { "k" => "v" } }) }
    response = client(fake).read("secret/data/app")

    assert_equal "r1", response.request_id
    assert_equal({ "data" => { "k" => "v" } }, response.data)
    request = fake.received.first

    assert_equal TOKEN, request["x-vault-token"]
    assert_equal "true", request["x-vault-request"]
    assert_equal V::VaultUserAgent.value, request["user-agent"]
    assert_nil request["x-vault-namespace"]
    assert_nil request["content-type"]
  end

  def test_generic_paths
    fake = vault
    %w[/v1/a/b /v1/c /v1/d /v1/e%20f /v1/caf%C3%A9 /v1/x:y@z].each { |path| fake.on("GET", path) { ok("data" => {}) } }
    client = client(fake)

    ["a/b", "/c", "v1/d", "/v1/e f", "café", "x:y@z"].each { |path| refute_nil client.read(path), path }
    assert_equal %w[/v1/a/b /v1/c /v1/d /v1/e%20f /v1/caf%C3%A9 /v1/x:y@z], fake.received.map(&:path)
  end

  def test_refuses_paths_that_would_go_elsewhere
    client = client(vault)

    ["", "/", "a//b", "../sys", "a/./b", "a/ .. /b", " a", "a ", "a?list=true", "a#f", "a%2f", "a\\b",
     "a\nb"].each do |path|
      assert_raises(ArgumentError, path.inspect) { client.read(path) }
    end
    assert_equal "A path is required.", assert_raises(ArgumentError) { client.read(nil) }.message
  end

  def test_write_list_delete
    fake = vault
    fake.on("POST", "/v1/secret/data/app") { |request| ok("data" => JSON.parse(request.body)) }
    fake.on("GET", "/v1/secret/metadata") { |request| ok("data" => { "keys" => ["a"], "q" => request.query }) }
    fake.on("DELETE", "/v1/secret/data/app") { [204, {}, ""] }
    client = client(fake)
    token = V::StaticVaultToken.new("enc::v1::abc")

    assert_equal({ "data" => { "k" => "v" }, "t" => "enc::v1::abc" },
                 client.write("secret/data/app", { "data" => { "k" => "v" }, "t" => token }).data)
    assert_equal "application/json", fake.received.first["content-type"]
    assert_equal ["a"], client.list("secret/metadata").data["keys"]
    assert_equal "list=true", fake.received.last.query
    assert_nil client.delete("secret/data/app")
    assert_raises(ArgumentError) { client.write("x", nil) }
  end

  def test_write_from_bytes_and_io
    fake = vault.on("POST", "/v1/transit/encrypt/k") { |request| ok("data" => { "got" => request.body }) }
    client = client(fake)

    assert_equal '{"a":1}', client.write_from_bytes("transit/encrypt/k", '{"a":1}').data["got"]
    buffer = HkdfGuard::SecretBuffer.from(+'{"b":2}')

    assert_equal '{"b":2}', client.write_from_bytes("transit/encrypt/k", buffer).data["got"]
    assert_equal '{"b":2}', buffer.read
    assert_equal '{"c":3}', client.write_from_io("transit/encrypt/k", StringIO.new(+'{"c":3}')).data["got"]
    assert_raises(ArgumentError) { client.write_from_bytes("x", 5) }
    assert_raises(ArgumentError) { client.write_from_io("x", 5) }
  end

  def test_query_parameters_are_sorted_and_escaped
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    options = V::VaultRequestOptions.new(query_parameters: [%w[b 2], ["a b", "x&y"], %w[b 1]])
    client(fake).read("x", options)

    assert_equal "a%20b=x%26y&b=2&b=1", fake.received.first.query
  end

  def test_a_body_that_isnt_an_envelope_is_its_data
    fake = vault.json("GET", "/v1/sys/seal-status", { "sealed" => false, "t" => 1 })

    response = client(fake).read("sys/seal-status")

    assert_equal({ "sealed" => false, "t" => 1 }, response.data)
    assert_nil response.request_id
  end

  def test_health_answers_with_any_status
    fake = vault.json("GET", "/v1/sys/health", { "initialized" => true, "sealed" => true }, status: 503)

    assert client(fake).read("sys/health").data["sealed"]
  end

  def test_a_304_is_nothing
    fake = vault.on("GET", "/v1/x") { [304, {}, ""] }

    assert_nil client(fake).read("x")
  end

  def test_errors_carry_vaults_list
    fake = vault.json("GET", "/v1/secret/data/denied", { "errors" => ["permission denied"] }, status: 403)
    error = assert_raises(V::VaultResponseError) { client(fake).read("secret/data/denied") }

    assert_equal "403 Forbidden: permission denied", error.message
    assert_equal ["permission denied"], error.errors
    assert_equal "GET", error.request_method
    assert_equal "#{fake.address}/v1/secret/data/denied", error.request_uri.to_s
    assert C.error_status?(error, 403)
    refute C.error_status?(error, 404)
    wrapped = begin
      begin
        raise error
      rescue V::VaultResponseError
        raise "outer"
      end
    rescue RuntimeError => e
      e
    end

    assert C.error_status?(wrapped, 403)
    refute C.error_status?(RuntimeError.new, 403)
    refute C.error_status?(nil, 403)
  end

  def test_a_login_token_is_protected_as_it_is_read
    fake = vault.on("POST", "/v1/auth/approle/login") do
      ok("auth" => { "client_token" => "hvs.new-login", "accessor" => "acc", "policies" => ["default"],
                     "lease_duration" => 3600, "renewable" => true, "metadata" => { "role" => "app" } })
    end
    response = client(fake).write("auth/approle/login", { "role_id" => "r", "secret_id" => "s" })
    auth = response.auth

    assert_kind_of V::StaticVaultToken, auth.client_token
    assert_equal "hvs.new-login", @protector.decrypt(auth.client_token.token)
    assert_equal ["acc", ["default"], 3600, true, { "role" => "app" }],
                 [auth.accessor, auth.policies, auth.lease_duration, auth.renewable, auth.metadata]
  end

  def test_a_lookups_token_is_redacted
    fake = vault.json("GET", "/v1/auth/token/lookup-self", { "data" => { "id" => TOKEN, "policies" => ["root"] } })

    assert_equal "*" * TOKEN.length, client(fake).read("auth/token/lookup-self").data["id"]
  end

  # An unwrapped lookup's response, or one reached by another path: known by the token, not the path.
  def test_a_held_token_returned_as_an_id_is_redacted_wherever_it_comes_from
    fake = vault.json("GET", "/v1/other", { "data" => { "id" => TOKEN, "nested" => { "id" => "keep" } } })
    data = client(fake).read("other").data

    assert_equal ["*" * TOKEN.length, "keep"], [data["id"], data["nested"]["id"]]

    fake.json("GET", "/v1/entity", { "data" => { "id" => "7d2e3179-f69b-450c-7179-ac8ee8bd8ca9" } })

    assert_equal "7d2e3179-f69b-450c-7179-ac8ee8bd8ca9", client(fake).read("entity").data["id"]
  end

  def test_a_lookup_is_known_by_the_path_vault_would_read
    lookup = ->(url) { HkdfGuard::Integration::HashiCorpVault::VaultJson.token_lookup?(URI(url)) }

    ["https://v/v1/auth/token/lookup", "https://v/v1/ns/auth/token/lookup-self/", "https://v/v1/auth%2Ftoken/lookup",
     "https://v/v1/auth/token/lookup?list=true"].each { |url| assert_equal [url, true], [url, lookup.call(url)] }
    ["https://v/v1/auth/token/lookup-accessor", "https://v/v1/secret/lookup"].each do |url|
      assert_equal [url, false], [url, lookup.call(url)]
    end
  end

  def test_unwrap
    fake = vault.on("PUT", "/v1/sys/wrapping/unwrap") do |request|
      ok("data" => { "token_seen" => request["x-vault-token"] }, "wrap_info" => nil)
    end
    wrapping = V::StaticVaultToken.protect(@protector, +"hvs.wrapping")
    response = client(fake).unwrap(wrapping)

    assert_equal "hvs.wrapping", response.data["token_seen"]
    assert_raises(ArgumentError) { client(fake).unwrap(nil) }
  end

  def test_unwrap_into_a_model
    model = Class.new(V::VaultModel) { field :value, :string }
    fake = vault.json("PUT", "/v1/sys/wrapping/unwrap", { "data" => { "value" => 5 } })

    assert_equal "5",
                 client(fake).unwrap(V::StaticVaultToken.protect(@protector, +"hvs.w"), data_type: model).data.value
    fake.json("GET", "/v1/plain", { "value" => "p" })

    assert_equal "p", client(fake).perform("GET", "/v1/plain", nil, nil, nil, model).data.value
  end

  def test_settings_go_on_every_request
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    client = client(fake)
    client.namespace = "team/a"
    client.mfa_credentials = ["m1:123", "m2:456"]
    client.response_wrapping_ttl = 300
    client.custom_headers = { "X-Custom" => %w[a b] }
    client.replication_forwarding_mode = V::ReplicationForwardingMode::ALWAYS
    seen = []
    client.request_callbacks = [->(request) { request.add_header("X-Extra", "1") }]
    client.response_callbacks = [->(request, response) { seen << [request.method, response.status] }]
    client.read("x")
    request = fake.received.last

    assert_equal "team/a", request["x-vault-namespace"]
    assert_equal 2, request.head.scan(/^X-Vault-Mfa: /i).size
    assert_equal "5m0s", request["x-vault-wrap-ttl"]
    assert_equal 2, request.head.scan(/^X-Custom: /i).size
    assert_equal "active-node", request["x-vault-forward"]
    assert_equal "1", request["x-extra"]
    assert_equal [["GET", 200]], seen
    client.replication_forwarding_mode = V::ReplicationForwardingMode::INCONSISTENT
    client.read("x")

    assert_equal "forward-active-node", fake.received.last["x-vault-inconsistent"]
  end

  def test_clearing_settings
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    client = client(fake)
    client.namespace = "ns"
    client.mfa_credentials = ["m"]
    client.response_wrapping_ttl = 5
    client.custom_headers = { "a" => "b" }
    client.request_callbacks = [->(_) { raise "called" }]
    client.response_callbacks = [->(_, _) { raise "called" }]
    client.replication_forwarding_mode = :always

    %i[clear_token clear_namespace clear_mfa_credentials clear_response_wrapping clear_custom_headers
       clear_request_callbacks clear_response_callbacks clear_replication_forwarding_mode].each do |clear|
      assert_nil client.public_send(clear)
    end
    client.read("x")
    request = fake.received.last

    %w[x-vault-token x-vault-namespace x-vault-mfa x-vault-wrap-ttl a x-vault-forward].each do |name|
      assert_nil request[name], name
    end
    client.namespace = ""
    client.read("x")

    assert_nil fake.received.last["x-vault-namespace"]
  end

  def test_token_setters
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    client = C.new(@protector, V::VaultClientOptions.new(address: fake.address))
    client.read("x")

    assert_nil fake.received.last["x-vault-token"]
    client.token = +"hvs.plain"
    client.read("x")

    assert_equal "hvs.plain", fake.received.last["x-vault-token"]
    client.token = client.protect_token(+"hvs.other")
    client.read("x")

    assert_equal "hvs.other", fake.received.last["x-vault-token"]
    request_token = V::StaticVaultToken.protect(@protector, +"hvs.request")
    client.read("x", V::VaultRequestOptions.new(token: request_token))

    assert_equal "hvs.request", fake.received.last["x-vault-token"]
    assert_raises(ArgumentError) { client.token = nil }
  end

  def test_setter_refusals
    client = client(vault)

    assert_raises(ArgumentError) { client.namespace = nil }
    assert_raises(ArgumentError) { client.namespace = "a\nb" }
    assert_raises(ArgumentError) { client.mfa_credentials = [""] }
    assert_raises(ArgumentError) { client.response_wrapping_ttl = -1 }
    assert_raises(ArgumentError) { client.custom_headers = nil }
    assert_raises(ArgumentError) { client.custom_headers = { "X-Vault-Token" => "x" } }
    assert_raises(ArgumentError) { client.replication_forwarding_mode = :sideways }
  end

  def test_an_unprotected_token_is_refused
    fake = vault
    client = C.new(@protector, V::VaultClientOptions.new(address: fake.address, token: V::StaticVaultToken.new(TOKEN)))

    assert_raises(HkdfGuard::InvalidOperationError) { client.read("x") }
    assert_empty fake.received
  end

  def test_clone_shares_connections_and_copies_settings
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    client = client(fake)
    client.namespace = "one"
    copy = client.clone
    copy.namespace = "two"
    client.read("x")
    copy.read("x")

    assert_equal(%w[one two], fake.received.map { |request| request["x-vault-namespace"] })
    assert_equal fake.address, client.options.address
  end

  def test_retries_as_the_options_say
    attempts = 0
    fake = vault.on("GET", "/v1/x") do
      attempts += 1
      attempts < 3 ? [503, {}, '{"errors":["sealed"]}'] : ok("data" => { "n" => attempts })
    end
    logger = HkdfGuardTest::RecordingLogger.new

    assert_equal 3, client(fake, logger: logger).read("x").data["n"]
    assert_equal 2, @sleeps.size
    assert(@sleeps.each_with_index.all? { |wait, i| wait.between?(i + 1, 1.5 * (i + 1)) })
    assert_equal [1, 1], logger.event_ids
    assert logger.entries.first.message.to_s
                 .start_with?("Vault request GET [name withheld] failed (503 Service Unavailable); retry 1 of 2 in ")
  end

  # P-2: a KV path ends in the secret's name.
  def test_logs_name_the_path_only_with_sensitive_logging_on
    fake = vault.json("GET", "/v1/secret/data/db", { "errors" => ["sealed"] }, status: 503)
    logger = HkdfGuardTest::RecordingLogger.new
    read = -> { assert_raises(V::VaultResponseError) { client(fake, logger: logger).read("secret/data/db") } }
    read.call
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::ROOT, &read)
    V::Log.retrying(logger, "GET", "/v1/secret/data/db", "no answer to https://v/v1/secret/data/db", 1, 2, 1)

    named = logger.entries.map { |entry| entry.message.to_s.include?("secret/data/db") }

    assert_equal [false, false, true, true, false], named
  end

  def test_gives_up_after_retry_max
    fake = vault.json("GET", "/v1/x", { "errors" => ["sealed"] }, status: 503)

    assert_equal 503, assert_raises(V::VaultResponseError) { client(fake).read("x") }.status_code
    assert_equal 3, fake.received.size
  end

  def test_retries_a_connection_failure
    fake = vault
    address = fake.address
    fake.close
    @vaults.clear
    client = C.new(@protector, V::VaultClientOptions.new(address: address), sleeper: @sleeps.method(:<<))

    assert_nil assert_raises(V::HttpRequestError) { client.read("x") }.status_code
    assert_equal 2, @sleeps.size
  end

  def test_a_write_is_sent_again_only_when_vault_cant_have_acted_on_it
    { 412 => 3, 429 => 3, 500 => 1, 502 => 1, 503 => 1 }.each do |status, sent|
      fake = vault.json("POST", "/v1/auth/token/create", { "errors" => ["no"] }, status: status)

      assert_raises(V::VaultResponseError) { client(fake).write("auth/token/create", {}) }
      assert_equal sent, fake.received.size, status.to_s
    end
  end

  def test_a_write_whose_connection_drops_is_not_sent_again_but_one_refused_is
    connections = 0
    server = TCPServer.new("127.0.0.1", 0)
    serving = Thread.new do
      loop do
        connection = server.accept
        connections += 1
        connection.readpartial(4096)
        connection.close
      end
    rescue IOError
      nil
    end
    address = "http://127.0.0.1:#{server.addr[1]}"
    client = C.new(@protector, V::VaultClientOptions.new(address: address), sleeper: @sleeps.method(:<<))

    assert_raises(V::HttpRequestError) { client.write("a", { "k" => "v" }) }
    assert_equal [1, []], [connections, @sleeps]
    assert_raises(V::HttpRequestError) { client.read("a") }
    assert_equal 4, connections
    server.close
    serving.join
    @sleeps.clear

    assert_raises(V::HttpRequestError) { client.write("a", { "k" => "v" }) }
    assert_equal 2, @sleeps.size
  end

  def test_replay_writes_sends_a_write_again_but_never_an_unwrap
    retry_options = V::VaultRetryOptions.new(replay_writes: true)
    { "a" => 3, "sys/wrapping/unwrap" => 1, "ns1/sys/wrapping/rewrap" => 1 }.each do |path, sent|
      fake = vault.json("POST", "/v1/#{path}", { "errors" => ["sealed"] }, status: 503)

      assert_raises(V::VaultResponseError) { client(fake, retry_options: retry_options).write(path, {}) }
      assert_equal sent, fake.received.size, path
    end
    error = assert_raises(ArgumentError) { client(vault, retry_options: V::VaultRetryOptions.new(replay_writes: "false")) }

    assert_equal "replay_writes must be true or false, not a String.", error.message
  end

  def test_custom_retry_policy_and_backoff
    fake = vault.json("GET", "/v1/x", { "errors" => ["no"] }, status: 400)
    retry_options = V::VaultRetryOptions.new(retry_max: 1, check_retry: ->(response, _) { response&.status == 400 },
                                             backoff: ->(_, _, _, _) { -5 })

    assert_raises(V::VaultResponseError) { client(fake, retry_options: retry_options).read("x") }
    assert_equal 2, fake.received.size
    assert_empty @sleeps

    never = V::VaultRetryOptions.new(check_retry: ->(_, _) { false })
    gone = vault
    address = gone.address
    gone.close
    @vaults.delete(gone)

    assert_raises(V::HttpRequestError) do
      C.new(@protector, V::VaultClientOptions.new(address: address, retry_options: never)).read("x")
    end
  end

  def test_rate_limiter_is_waited_on
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    waits = []
    limiter = V::VaultRateLimiter.new(1, 1, clock: -> { 0 }, sleeper: waits.method(:<<))
    client = client(fake, rate_limiter: limiter)
    2.times { client.read("x") }

    assert_equal [1.0], waits
  end

  def test_read_your_writes
    first = ["v1:c:1:1:"].pack("m0")
    second = ["v1:c:2:2:"].pack("m0")
    fake = vault
    fake.on("POST", "/v1/a") { [200, { "X-Vault-Index" => first }, '{"data":{}}'] }
    fake.on("POST", "/v1/b") { [200, { "X-Vault-Index" => second }, '{"data":{}}'] }
    fake.json("GET", "/v1/c", { "data" => {} })
    client = client(fake, enforce_read_your_writes_consistency: true)
    client.write("a", {})
    copy = client.clone
    client.write("b", {})
    client.read("c")
    copy.read("c")

    assert_equal [second], fake.received[2].headers.values_at("x-vault-index")
    assert_equal first, fake.received[3]["x-vault-index"]
  end

  def test_response_size_is_bounded
    fake = vault
    fake.on("GET", "/v1/big") { ok("data" => { "x" => "y" * 2000 }) }
    fake.on("GET", "/v1/chunked") do
      lambda do |socket|
        socket.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        socket.write("7d0\r\n#{'z' * 2000}\r\n0\r\n\r\n")
      end
    end
    client = client(fake, max_response_bytes: 1000)

    assert_match(%r{\AVault's response to GET /v1/big is \d+ bytes, over MaxResponseBytes \(1000\)\.\z},
                 assert_raises(HkdfGuard::InvalidDataError) { client.read("big") }.message)
    assert_equal "Vault's response to GET /v1/chunked is over MaxResponseBytes (1000).",
                 assert_raises(HkdfGuard::InvalidDataError) { client.read("chunked") }.message
  end

  def test_times_out_as_a_whole
    fake = vault.on("GET", "/v1/slow") { :hang }
    client = client(fake, request_timeout: 0.2)

    assert_equal "Vault didn't answer GET /v1/slow within 200ms.",
                 assert_raises(V::VaultTimeoutError) { client.read("slow") }.message
  end

  def test_a_retry_wait_stops_at_the_deadline
    fake = vault.json("GET", "/v1/x", { "errors" => [] }, status: 503)
    clock = VaultTest::Clock.new
    sleeper = ->(seconds) { clock.advance(seconds) }
    slow = V::VaultRetryOptions.new(backoff: ->(*) { 5 })
    client = C.new(@protector, options(fake, request_timeout: 1.5, retry_options: slow), sleeper: sleeper, clock: clock)

    assert_raises(V::VaultTimeoutError) { client.read("x") }
    assert_equal 1, fake.received.size
  end

  def test_retries_without_a_timeout_wait_in_full
    attempts = 0
    fake = vault.on("GET", "/v1/x") { (attempts += 1) == 1 ? [503, {}, ""] : ok("data" => {}) }
    client(fake, request_timeout: 0, retry_options: V::VaultRetryOptions.new(backoff: ->(*) { 7 })).read("x")

    assert_equal [7], @sleeps
  end

  def test_a_namespace_in_the_options
    fake = vault.json("GET", "/v1/x", { "data" => {} })
    client(fake, namespace: "team").read("x")

    assert_equal "team", fake.received.first["x-vault-namespace"]
  end

  def test_no_timeout
    fake = vault.json("GET", "/v1/x", { "data" => { "a" => 1 } })

    assert_equal 1, client(fake, request_timeout: 0).read("x").data["a"]
  end
end
