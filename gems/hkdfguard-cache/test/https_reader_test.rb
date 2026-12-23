# frozen_string_literal: true

require_relative "test_helper"
require_relative "../../../test/support/heap_scan"

class HttpsReaderTest < Minitest::Test
  Reader = HkdfGuard::Cache::HttpsReader
  StoreError = HkdfGuard::Cache::RemoteSecretStoreError
  Store = HkdfGuardTest::FakeStore

  def setup
    @fakes = []
  end

  def teardown
    @fakes.each(&:close)
  end

  def fake = Store.start.tap { |server| @fakes << server }

  def reader(server, **) = Reader.new(server.address, cert_store: Store.cert_store, retries: 0, **)

  def test_gets_with_headers_and_reads_the_whole_answer
    server = fake.on("GET", "/secrets/a") { [200, { "Content-Type" => "application/json", "X-Ms" => "1" }, "{}"] }

    response = reader(server, user_agent: "test/1").get("/secrets/a?api-version=7.5", { "Authorization" => "Bearer t" },
                                                        read_limit: 100)

    assert_equal [200, "OK", "{}"], [response.status, response.reason, response.body]
    assert_equal Encoding::BINARY, response.body.encoding
    assert_equal "1", response.headers["x-ms"]
    request = server.received.first

    assert_equal "/secrets/a?api-version=7.5", request.target
    assert_equal "Bearer t", request["authorization"]
    assert_equal "test/1", request["user-agent"]
    assert_equal "identity", request["accept-encoding"]
  end

  def test_any_status_is_an_answer_and_redirects_are_not_followed
    server = fake.on("GET", "/r") { [302, { "Location" => "https://elsewhere.example/" }, ""] }

    response = reader(server).get("/r", {}, read_limit: 10)

    assert_equal 302, response.status
    assert_equal 1, server.received.size
  end

  def test_a_large_body_grows_its_buffer
    body = "x" * 100_000
    server = fake.on("GET", "/big") { [200, {}, body] }

    assert_equal body, reader(server).get("/big", {}, read_limit: 200_000).body
  end

  # L26 (second review): a chunk is appended without a copy that shares its buffer, so wiping the
  # chunk and then the body leaves no copy of the secret, binary chunk or not.
  def test_appending_leaves_no_copy_of_the_secret
    reader = Reader.new("https://store.example", retries: 0)
    [Encoding::BINARY, Encoding::UTF_8].each do |encoding|
      secret = HkdfGuardTest::HeapScan.secret
      left = HkdfGuardTest::HeapScan.copies_left(secret) do
        chunk = (+'{"value":"' << secret << %(","id":"#{'x' * 5_000}"})).force_encoding(encoding)
        HkdfGuard::ArrayUtility.zero_memory(secret)
        body, = reader.send(:append, String.new(capacity: 16, encoding: Encoding::BINARY), 16, chunk, 100_000)

        assert_equal "\0" * chunk.bytesize, chunk
        HkdfGuard::ArrayUtility.zero_memory(body)
      end

      assert_equal 0, left, "copies of the secret left from a #{encoding} chunk"
    end
  end

  def test_a_body_without_a_length_is_read_and_bounded
    chunked = lambda do |socket|
      socket.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
      3.times { socket.write("4000\r\n#{'y' * 0x4000}\r\n") }
      socket.write("0\r\n\r\n")
    end
    server = fake.on("GET", "/chunked", &->(_) { chunked })

    assert_equal 3 * 0x4000, reader(server).get("/chunked", {}, read_limit: 100_000).body.bytesize
    error = assert_raises(HkdfGuard::InvalidDataError) { reader(server).get("/chunked", {}, read_limit: 20_000) }

    assert_equal "The response body is longer than 20000 bytes.", error.message
  end

  def test_a_declared_length_over_the_limit_is_refused_before_reading
    server = fake.on("GET", "/big") { [200, {}, "z" * 50] }

    assert_raises(HkdfGuard::InvalidDataError) { reader(server).get("/big", {}, read_limit: 49) }
  end

  def test_a_body_that_takes_too_long_is_a_failure
    slow = lambda do |socket|
      socket.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
      4.times do
        socket.write("1\r\na\r\n")
        sleep 0.4
      end
      socket.write("0\r\n\r\n")
    end
    server = fake.on("GET", "/slow", &->(_) { slow })

    error = assert_raises(StoreError) { reader(server, timeout: 1).get("/slow?q=secret", {}, read_limit: 10) }

    assert_match(%r{\AGET https://127\.0\.0\.1 failed: the body took more than 1 seconds}, error.message)
    assert_nil error.status_code
    error = HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_raises(StoreError) { reader(server, timeout: 1).get("/slow?q=secret", {}, read_limit: 10) }
    end

    assert_match(%r{\AGET https://127\.0\.0\.1/slow failed: }, error.message)
  end

  def test_an_untrusted_server_or_no_server_is_a_failure
    server = fake.on("GET", "/x") { [200, {}, ""] }
    untrusted = Reader.new(server.address, cert_store: OpenSSL::X509::Store.new, retries: 0)

    assert_raises(StoreError) { untrusted.get("/x", {}, read_limit: 10) }
    closed = fake
    address = closed.address
    closed.close

    assert_raises(StoreError) { Reader.new(address, retries: 0).get("/x", {}, read_limit: 10) }
  end

  def test_transient_failures_are_retried_with_growing_delays
    answers = [[503, {}, "busy"], [429, { "Retry-After" => "7" }, ""], [429, { "Retry-After" => "999" }, ""],
               [500, { "Retry-After" => "soon" }, ""], [200, {}, "ok"]]
    server = fake.on("GET", "/t") { answers.shift }
    waits = []

    response = Reader.new(server.address, cert_store: Store.cert_store, retries: 4, retry_delay: 0.5,
                                          sleeper: waits.method(:<<)).get("/t", {}, read_limit: 10)

    assert_equal [200, "ok"], [response.status, response.body]
    assert_equal [0.5, 7, 60, 4.0], waits
    assert_equal 5, server.received.size
  end

  def test_the_last_transient_answer_is_returned_and_other_answers_are_not_retried
    server = fake.on("GET", "/t") { [503, {}, "busy"] }.on("GET", "/f") { [403, {}, "no"] }
    waits = []
    reader = Reader.new(server.address, cert_store: Store.cert_store, retries: 2, retry_delay: 40,
                                        sleeper: waits.method(:<<))

    assert_equal 503, reader.get("/t", {}, read_limit: 10).status
    assert_equal 403, reader.get("/f", {}, read_limit: 10).status
    assert_equal [40, 60], waits
    assert_equal 4, server.received.size
  end

  def test_a_lost_connection_is_retried_then_reported
    calls = 0
    server = fake.on("GET", "/c") { (calls += 1) == 1 ? :close : [200, {}, "ok"] }.on("GET", "/d") { :close }
    reader = Reader.new(server.address, cert_store: Store.cert_store, retries: 1, sleeper: ->(_) {})

    assert_equal "ok", reader.get("/c", {}, read_limit: 10).body
    assert_raises(StoreError) { reader.get("/d", {}, read_limit: 10) }
    assert_equal 4, server.received.size
  end

  def test_addresses_and_timeouts_are_checked
    ["http://a", "https://", "https://u@a", "https://a?q", "https://a#f", "not a uri at all",
     "https://[::"].each do |address|
      assert_raises(ArgumentError, address) { Reader.new(address) }
    end
    # Second-review nit: credentials in the address are never quoted.
    bare = "'https://a.example/x' (its user info, query and fragment not shown)"
    { "https://user:hunter2@a.example/x?key=k3y" => bare, "https://u:hunter2@[::" => "The store's address" }
      .each do |address, shown|
      message = assert_raises(ArgumentError) { Reader.new(address) }.message

      assert_includes message, shown
      refute_match(/hunter2|k3y/, message)
    end
    [0, -1, 3601, "5"].each { |timeout| assert_raises(ArgumentError) { Reader.new("https://a", timeout: timeout) } }
    [-1, 11, 1.5].each { |retries| assert_raises(ArgumentError) { Reader.new("https://a", retries: retries) } }
    [-1, 61, "1"].each { |delay| assert_raises(ArgumentError) { Reader.new("https://a", retry_delay: delay) } }
    reader = Reader.new(URI("https://a.example:8443/ignored"), timeout: 5)

    assert_equal ["a.example", 8443, 5, 3, 0.8], [reader.base.host, reader.base.port, reader.timeout, reader.retries,
                                                  reader.retry_delay]
  end

  def test_a_refusal_names_the_stores_error
    answer = ->(status, body) { Reader::Response.new(status, "Forbidden", {}, body) }
    azure = StoreError.refusal("Key Vault", "secret 'a'",
                               answer.call(403, '{"error":{"code":"Forbidden","message":"No."}}'))
    denied = '{"error":{"code":403,"message":"Denied.","status":"PERMISSION_DENIED"}}'
    google = StoreError.refusal("Secret Manager", "x", answer.call(403, denied))

    assert_equal ["Key Vault refused secret 'a': 403 Forbidden (Forbidden: No.).", 403, "Forbidden"],
                 [azure.message, azure.status_code, azure.error_code]
    assert_equal "Secret Manager refused x: 403 Forbidden (PERMISSION_DENIED: Denied.).", google.message
    assert_equal "PERMISSION_DENIED", google.error_code
    ["", "[]", '{"error":"no"}', "{", "\xFF".b].each do |body|
      error = StoreError.refusal("S", "x", answer.call(500, body))

      assert_equal ["S refused x: 500 Forbidden.", nil], [error.message, error.error_code]
    end
    assert_equal "S refused x: 500.", StoreError.refusal("S", "x", Reader::Response.new(500, "", {}, "")).message
  end

  def test_the_store_error_carries_its_codes
    error = StoreError.new("no", status_code: 403, error_code: "Forbidden")

    assert_equal ["no", 403, "Forbidden"], [error.message, error.status_code, error.error_code]
    assert_nil StoreError.new.status_code
  end
end
