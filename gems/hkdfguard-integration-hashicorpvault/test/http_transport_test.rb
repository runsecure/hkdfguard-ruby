# frozen_string_literal: true

require "test_helper"
require_relative "../../../test/support/slow_peers"

class HttpTransportTest < Minitest::Test
  V = VaultTest::V
  Certs = VaultTest::Certs

  def setup
    @vaults = []
  end

  def teardown
    @vaults.each(&:close)
  end

  def vault(**options)
    VaultTest::FakeVault.new(**options).tap { |fake| @vaults << fake }
  end

  def transport(fake, address: fake.address, **)
    V::HttpTransport.new(V::VaultHttp.api_base(address), **)
  end

  def get(transport, target = "secret/data/app", read_limit: 1024, **)
    transport.request("GET", target, timeout: 5, read_limit: read_limit, **)
  end

  def token(text = VaultTest::TOKEN) = HkdfGuard::SecretBuffer.from(+text)

  def test_sends_the_token_and_reads_the_answer
    fake = vault.json("GET", "/v1/secret/data/app", { "data" => { "data" => { "value" => "s3cret" } } },
                      headers: { "X-Vault-Index" => "abc" })
    secret = token
    response = get(transport(fake), "secret/data/app?version=2", token: secret,
                                                                 headers: V::VaultHttp.request_headers("team"))

    assert_equal 200, response.status
    assert_equal "OK", response.reason
    assert_predicate response, :success?
    assert_equal "abc", response["X-Vault-Index"]
    assert_equal '{"data":{"data":{"value":"s3cret"}}}', response.body
    assert_equal Encoding::BINARY, response.body.encoding
    refute response.truncated
    request = fake.received.first

    assert_equal "/v1/secret/data/app?version=2", request.target
    assert_equal VaultTest::TOKEN, request["x-vault-token"]
    assert_equal "true", request["x-vault-request"]
    assert_equal "team", request["x-vault-namespace"]
    assert_equal "identity", request["accept-encoding"]
    assert_equal V::VaultUserAgent.value, request["user-agent"]
    assert_equal 1, request.head.scan("X-Vault-Token").size
    assert_equal VaultTest::TOKEN, secret.read
  end

  def test_sends_a_body_without_a_token
    fake = vault.on("PUT", "/v1/sys/wrapping/unwrap") { |request| [200, {}, request.body.reverse] }
    response = transport(fake).request("PUT", "sys/wrapping/unwrap", timeout: 5, read_limit: 64, body: "abc",
                                                                     headers: { "Content-Type" => "application/json" })

    assert_equal "cba", response.body
    assert_nil fake.received.first["x-vault-token"]
  end

  def test_an_absolute_target
    fake = vault.json("GET", "/elsewhere", {})

    assert_equal 200, get(transport(fake), URI("#{fake.address}/elsewhere")).status
  end

  def test_error_status_is_an_answer
    fake = vault

    response = get(transport(fake))

    assert_equal 404, response.status
    refute_predicate response, :success?
    assert_equal '{"errors":[]}', response.body
  end

  def test_no_body
    fake = vault.on("GET", "/v1/sys/health") { [204, {}, ""] }

    assert_equal "", get(transport(fake), "sys/health").body
    head = transport(fake).request("HEAD", "sys/health", timeout: 5, read_limit: 10)

    assert_equal 404, head.status
    assert_equal "", head.body
  end

  def test_stops_one_byte_past_the_read_limit
    fake = vault.on("GET", "/v1/big") { [200, {}, "x" * 100_000] }
    response = get(transport(fake), "big", read_limit: 50_000)

    assert response.truncated
    assert_equal 50_001, response.body.bytesize

    exact = get(transport(fake), "big", read_limit: 100_000)

    refute exact.truncated
    assert_equal 100_000, exact.body.bytesize
  end

  def test_grows_its_buffer_for_a_chunked_body
    chunks = Array.new(20) { |i| (i.to_s * 5000)[0, 5000] }
    fake = vault.on("GET", "/v1/chunked") do
      lambda do |socket|
        socket.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        chunks.each { |chunk| socket.write("#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n") }
        socket.write("0\r\n\r\n")
      end
    end

    assert_equal chunks.join, get(transport(fake), "chunked", read_limit: 1_000_000).body
    assert_equal 30_001, get(transport(fake), "chunked", read_limit: 30_000).body.bytesize
  end

  def test_wipes_the_body_when_reading_fails
    fake = vault.on("GET", "/v1/cut") do
      ->(socket) { socket.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort") }
    end

    error = assert_raises(V::HttpRequestError) { get(transport(fake), "cut") }

    assert_nil error.status_code
    assert_match(%r{\AVault request GET /v1/cut failed: }, error.message)
  end

  def test_a_hang_up_is_a_request_error
    fake = vault.on("GET", "/v1/x") { :close }

    assert_match(/failed/, assert_raises(V::HttpRequestError) { get(transport(fake), "x") }.message)
  end

  def test_connection_refused
    fake = vault
    address = fake.address
    fake.close
    @vaults.clear

    error = assert_raises(V::HttpRequestError) { get(V::HttpTransport.new(V::VaultHttp.api_base(address))) }

    assert_nil error.status_code
    assert_kind_of SystemCallError, error.cause
    assert V::VaultHttp.transient?(error)
  end

  def test_a_slow_answer_times_out
    fake = vault.on("GET", "/v1/slow") { :hang }
    error = assert_raises(V::VaultTimeoutError) do
      transport(fake).request("GET", "slow", timeout: 0.2, read_limit: 10)
    end

    assert_match(%r{\AVault request GET /v1/slow timed out after 200ms}, error.message)
  end

  def test_cutting_a_connection_already_closed_does_nothing
    fake = vault.json("GET", "/v1/x", { "a" => 1 })
    http = V::HttpTransport.const_get(:LimitedHttp).new("127.0.0.1", fake.port, nil)
    http.start
    http.instance_variable_get(:@socket).close

    assert_nil http.cut!
  end

  def test_without_a_timeout_nothing_watches_the_exchange
    during = nil
    fake = vault.on("GET", "/v1/x") do
      during = Thread.list.size
      [200, {}, "{}"]
    end
    # Ruby's Timeout keeps a thread from its first use on, which connecting may be: used before counting.
    Timeout.timeout(1) { nil }
    threads = Thread.list.size
    response = transport(fake).request("GET", "x", timeout: nil, read_limit: 1024)

    assert_equal 200, response.status
    # Counted while the exchange runs, when the one more is the fake Vault's own, answering it. Counted
    # after, that one may or may not have ended.
    assert_operator during, :<=, threads + 1
  end

  def test_headers_trickled_in_time_out_with_the_whole_request
    fake = vault.on("GET", "/v1/trickle") do
      lambda do |socket|
        socket.write("HTTP/1.1 200 OK\r\n")
        60.times do |i|
          socket.write("X-Line-#{i}: x\r\n")
          sleep 0.05
        end
        socket.write("Content-Length: 0\r\n\r\n")
      rescue IOError, SystemCallError
        nil
      end
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    assert_raises(V::VaultTimeoutError) { transport(fake).request("GET", "trickle", timeout: 0.5, read_limit: 10) }
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 1.5
  end

  def test_a_head_longer_than_the_limit_is_refused
    many = "#{(1..2000).map { |i| "X-Header-#{i}: #{'v' * 30}\r\n" }.join}Content-Length: 0\r\n\r\n"
    endless = "X-Long: #{'v' * 100_000}"
    [many, endless].each do |head|
      fake = vault.on("GET", "/v1/big") do
        lambda do |socket|
          socket.write("HTTP/1.1 200 OK\r\n#{head}")
        rescue IOError, SystemCallError
          nil
        end
      end
      error = assert_raises(V::HttpRequestError) { transport(fake).request("GET", "big", timeout: 5, read_limit: 10) }

      assert_match(/status line and headers are longer than 65536 bytes/, error.message)
    end
  end

  def test_a_slow_body_times_out
    fake = vault.on("GET", "/v1/trickle") do
      lambda do |socket|
        socket.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
        5.times do
          socket.write("x" * 10)
          sleep 0.1
        end
      end
    end
    clock = VaultTest::Clock.new
    reads = 0
    ticking = lambda do
      reads += 1
      clock.advance(1) if reads > 3
      clock.call
    end

    error = assert_raises(V::VaultTimeoutError) do
      transport(fake, clock: ticking).request("GET", "trickle", timeout: 2.5, read_limit: 1000)
    end
    assert_equal "Vault request GET /v1/trickle timed out after 2.5s.", error.message
  end

  # The watchdog fires, but its cut doesn't stop the read (the deadline passing between the reader's
  # last check and the watchdog's stop): the body is read whole, and still discarded as a timeout. That
  # window is too narrow to hit by timing, so here the clock tells the watchdog's thread the deadline
  # has passed and the reading thread it hasn't, and the cut does nothing.
  def test_an_answer_finished_after_the_watchdog_fired_is_discarded
    fake = vault.json("GET", "/v1/late", { "data" => { "value" => "s3cret" } })
    reader = Thread.current
    clock = -> { Thread.current == reader ? 0.0 : 1_000.0 }
    limited = V::HttpTransport.const_get(:LimitedHttp, false)
    # Removed before each redefinition, so -w has nothing to warn about.
    limited.alias_method(:real_cut!, :cut!)
    limited.remove_method(:cut!)
    limited.define_method(:cut!) { nil }

    error = assert_raises(V::VaultTimeoutError) do
      transport(fake, clock: clock).request("GET", "late", timeout: 5, read_limit: 1000)
    end
    assert_match(%r{\AVault request GET /v1/late timed out after }, error.message)
  ensure
    limited&.remove_method(:cut!)
    limited&.alias_method(:cut!, :real_cut!)
    limited&.remove_method(:real_cut!)
  end

  def test_a_spent_deadline_sends_nothing
    fake = vault
    clock = VaultTest::Clock.new
    late = lambda do
      clock.advance(10)
      clock.call
    end

    assert_raises(V::VaultTimeoutError) { transport(fake, clock: late).request("GET", "x", timeout: 1, read_limit: 1) }
    assert_empty fake.received
  end

  # A name checked as loopback is resolved again as the connection is made, and could lead elsewhere by
  # then: here the connection reports another machine's address.
  def connected_elsewhere(address = "10.1.1.1")
    real = TCPSocket.method(:open)
    sockets = []
    open = lambda do |*args, **options|
      real.call(*args, **options).tap do |socket|
        sockets << socket
        socket.define_singleton_method(:remote_address) { Addrinfo.tcp(address, 8200) }
      end
    end
    TCPSocket.stub(:open, open) { yield sockets }
  end

  def test_plain_http_is_sent_only_over_a_connection_that_is_loopback
    fake = vault.json("GET", "/v1/x", {})
    connected_elsewhere do |sockets|
      %w[127.0.0.1 localhost].each do |host|
        secret = token
        error = assert_raises(V::HttpRequestError) { get(transport(fake, address: fake.address(host)), "x", token: secret) }

        assert_equal "Vault request GET /v1/x failed: the address led to 10.1.1.1, which isn't loopback, and plain " \
                     "http would carry the token there in the clear", error.message
        assert_predicate sockets.last, :closed?
      end
    end

    connected_elsewhere("fe80::1") { assert_raises(V::HttpRequestError) { get(transport(fake), "x") } }

    assert_empty fake.received
    connected_elsewhere("::1") { assert_equal 200, get(transport(fake), "x").status }
  end

  def test_plain_http_goes_elsewhere_only_when_allowed_and_https_wherever_it_leads
    fake = vault.json("GET", "/v1/x", {})
    secure = tls_vault.json("GET", "/v1/x", {})
    connected_elsewhere do
      assert_equal 200, get(transport(fake, allow_unencrypted_http: true), "x").status
      assert_equal 200, get(transport(secure, tls: ca_pem_options), "x").status
    end
  end

  def test_a_failures_own_message_is_one_line_and_short
    fake = vault.on("GET", "/v1/x") { ->(socket) { socket.write("no\e[2J#{'b' * 5000}\r\n\r\n") } }
    message = assert_raises(V::HttpRequestError) { get(transport(fake), "x") }.message

    refute_match(/[[:cntrl:]]/, message)
    assert_equal 1024, message.delete_prefix("Vault request GET /v1/x failed: ").length
  end

  # SSL_CERT_FILE replaces OpenSSL's own CAs, so whoever sets it could have the client trust their server.
  def test_openssls_own_variables_are_ignored_unless_allowed
    fake = tls_vault.json("GET", "/v1/x", {})
    logger = HkdfGuardTest::RecordingLogger.new
    Dir.mktmpdir do |dir|
      file = File.join(dir, "ca.pem")
      File.write(file, Certs.ca.pem)
      File.write(File.join(dir, "#{Certs.ca.certificate.subject.hash.to_s(16).rjust(8, '0')}.0"), Certs.ca.pem)
      [{ "SSL_CERT_FILE" => file }, { "SSL_CERT_DIR" => dir }].each do |variables|
        with_env({ "SSL_CERT_FILE" => nil, "SSL_CERT_DIR" => nil }.merge(variables)) do
          assert_raises(V::HttpRequestError) { get(transport(fake, logger: logger), "x") }
          assert_empty logger.entries
          allowed = V::VaultTlsOptions.new(allow_ca_from_environment: true)

          assert_equal 200, get(transport(fake, tls: allowed, logger: logger), "x").status
          assert_equal [4], logger.event_ids
          assert_includes logger.entries.pop.message.to_s, "(#{variables.keys.first})"
        end
      end
    end
  end

  def test_ignores_a_proxy_for_loopback
    fake = vault.json("GET", "/v1/x", {})

    with_env("http_proxy" => "http://127.0.0.1:9", "HTTP_PROXY" => "http://127.0.0.1:9") do
      assert_equal 200, get(transport(fake), "x").status
    end
  end

  def test_uses_the_environment_proxy_elsewhere
    transport = V::HttpTransport.new(URI("https://vault.example.invalid/v1/"))
    http = transport.send(:connection, URI("https://vault.example.invalid/v1/x"),
                          Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5)

    assert_predicate http, :proxy_from_env?
    assert_predicate http, :use_ssl?
  end

  # L31 (second review): the reply to CONNECT is within the request's timeout; a header every 0.3 s
  # held a one-second request for 12.7 s before.
  def test_a_proxy_trickling_its_reply_to_connect_times_out
    proxy = HkdfGuardTest::SlowPeer.trickling_proxy
    transport = V::HttpTransport.new(URI("https://vault.example.invalid/v1/"))
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    # Both spellings name the proxy: on Windows they are one variable, so clearing either clears both.
    address = "http://127.0.0.1:#{proxy.port}"
    with_env("http_proxy" => address, "HTTP_PROXY" => address, "no_proxy" => nil, "NO_PROXY" => nil) do
      error = assert_raises(V::VaultTimeoutError) { transport.request("GET", "x", timeout: 1, read_limit: 10) }

      assert_match(%r{\AVault request GET /v1/x timed out after 1s}, error.message)
    end
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 4
  ensure
    proxy&.close
  end

  # L30 (second review): with no timeout, a chunk-size line with no line break is refused at the line
  # limit; before, it was buffered whole (300 MiB in the reviewer's run).
  def test_an_endless_chunk_size_line_is_refused_without_a_timeout
    peer = HkdfGuardTest::SlowPeer.endless_line("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                                                4 * HkdfGuard::Cache::LimitedHttp::MAX_LINE_BYTES)
    transport = V::HttpTransport.new(URI("http://127.0.0.1:#{peer.port}/v1/"))
    error = assert_raises(V::HttpRequestError) { transport.request("GET", "x", timeout: nil, read_limit: 1024) }

    assert_match(/a line of the response is longer than 65536 bytes/, error.message)
  ensure
    peer&.close
  end

  def test_refuses_a_base_that_isnt_a_uri
    assert_raises(ArgumentError) { V::HttpTransport.new("https://vault") }
  end

  def test_refuses_a_request_line_with_a_line_break
    fake = vault

    assert_equal "The request target isn't a URI path.",
                 assert_raises(ArgumentError) { get(transport(fake), "x\r\nInjected: 1", token: token) }.message
    assert_empty fake.received
  end

  # TLS

  def tls_vault(issued = Certs.server, **)
    vault(ssl_context: VaultTest::FakeVault.ssl_context(issued, **))
  end

  def ca_pem_options = V::VaultTlsOptions.new(server_certificate_pem: Certs.ca.pem)

  def test_tls_with_a_private_ca
    fake = tls_vault.json("GET", "/v1/x", { "ok" => true })
    secret = token

    assert_equal '{"ok":true}', get(transport(fake, tls: ca_pem_options), "x", token: secret).body
    assert_equal VaultTest::TOKEN, fake.received.first["x-vault-token"]
    assert_equal "https://localhost:#{fake.port}/v1/",
                 transport(fake, address: fake.address("localhost"), tls: ca_pem_options).base.to_s
  end

  def test_tls_refuses_an_untrusted_certificate
    fake = tls_vault
    error = assert_raises(V::HttpRequestError) { get(transport(fake)) }

    assert_kind_of OpenSSL::SSL::SSLError, error.cause
    refute V::VaultRetryOptions.default_retry_policy(nil, error)
    assert_empty fake.received
  end

  def test_tls_refuses_another_cas_certificate
    fake = tls_vault

    assert_raises(V::HttpRequestError) do
      get(transport(fake, tls: V::VaultTlsOptions.new(server_certificate_pem: Certs.other_ca.pem)))
    end
  end

  def test_tls_refuses_a_certificate_for_another_name
    fake = tls_vault(Certs.named_server)

    assert_raises(V::HttpRequestError) { get(transport(fake, tls: ca_pem_options)) }
  end

  def test_tls_refuses_a_client_certificate_standing_in_for_a_server
    fake = tls_vault(Certs.client_only)

    assert_raises(V::HttpRequestError) { get(transport(fake, tls: ca_pem_options)) }
  end

  def test_tls_server_name
    fake = tls_vault(Certs.named_server).json("GET", "/v1/x", {})
    options = V::VaultTlsOptions.new(server_certificate_pem: Certs.ca.pem, server_name: "vault.internal")

    assert_equal 200, get(transport(fake, tls: options), "x").status

    wrong = V::VaultTlsOptions.new(server_certificate_pem: Certs.ca.pem, server_name: "other.internal")

    assert_raises(V::HttpRequestError) { get(transport(fake, tls: wrong), "x") }
    untrusted = V::VaultTlsOptions.new(server_certificate_pem: Certs.other_ca.pem, server_name: "vault.internal")

    assert_raises(V::HttpRequestError) { get(transport(fake, tls: untrusted), "x") }
  end

  def test_tls_skip_verify_warns
    fake = tls_vault(Certs.named_server).json("GET", "/v1/x", {})
    logger = HkdfGuardTest::RecordingLogger.new

    assert_equal 200,
                 get(transport(fake, tls: V::VaultTlsOptions.new(insecure_skip_verify: true), logger: logger),
                     "x").status
    assert_equal [3], logger.event_ids
  end

  def test_tls_client_certificate
    fake = tls_vault(client_ca: Certs.ca).json("GET", "/v1/x", {})
    options = V::VaultTlsOptions.new(server_certificate_pem: Certs.ca.pem, client_certificate_pem: Certs.client.pem,
                                     client_certificate_key_pem: Certs.client.key_pem)

    assert_equal 200, get(transport(fake, tls: options), "x").status
    assert_raises(V::HttpRequestError) { get(transport(fake, tls: ca_pem_options), "x") }
  end

  def test_tls_client_certificate_with_a_chain
    intermediate = Certs.issue("/CN=Intermediate", issuer: Certs.ca, authority: true)
    leaf = Certs.issue("/CN=leaf-client", issuer: intermediate, usage: "clientAuth")
    fake = tls_vault(client_ca: Certs.ca).json("GET", "/v1/x", {})
    options = V::VaultTlsOptions.new(server_certificate_pem: Certs.ca.pem,
                                     client_certificate_pem: leaf.pem + intermediate.pem,
                                     client_certificate_key_pem: leaf.key_pem)

    assert_equal 200, get(transport(fake, tls: options), "x").status
  end

  private

  def with_env(values)
    saved = values.keys.to_h { |key| [key, ENV.fetch(key, nil)] }
    values.each { |key, value| ENV[key] = value }
    yield
  ensure
    saved.each { |key, value| ENV[key] = value }
  end
end
