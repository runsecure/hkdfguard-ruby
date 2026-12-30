# frozen_string_literal: true

require "test_helper"
require_relative "vault_client_test_case"

class VaultClientRedirectTest < Minitest::Test
  include VaultClientTestCase

  def test_read_raw
    fake = vault.on("GET", "/v1/raw") { [418, { "X-Thing" => "t" }, "teapot"] }
    response = client(fake).read_raw("raw")

    assert_equal [418, "teapot", "t"], [response.status, response.body, response["x-thing"]]
  end

  def test_a_client_without_a_token_holds_none_to_redact
    fake = vault.json("GET", "/v1/other", { "data" => { "id" => "keep" } })

    assert_equal "keep", client(fake, token: nil).read("other").data["id"]
    assert_nil fake.received.first["x-vault-token"]
  end

  # Redirects

  def redirecting(status, location, follow: true, **settings)
    fake = vault
    fake.on("GET", "/v1/from") { [status, { "Location" => location }, ""] }
    fake.json("GET", "/v1/to", { "data" => { "landed" => true } })
    [fake, client(fake, follow_redirects: follow, **settings)]
  end

  def redirect_error(status, location, **settings)
    fake, client = redirecting(status, location.respond_to?(:call) ? location.call(vault) : location, **settings)
    error = assert_raises(V::VaultRedirectError) { client.read("from") }
    [error, fake]
  end

  def test_follows_one_redirect_when_asked
    logger = HkdfGuardTest::RecordingLogger.new
    [301, 302, 307, 308].each do |status|
      fake = vault
      fake.on("GET", "/v1/from") { [status, { "Location" => "/v1/to?token=secret" }, ""] }
      fake.json("GET", "/v1/to", { "data" => { "landed" => true } })

      assert client(fake, follow_redirects: true, logger: logger).read("from").data["landed"]
      assert_equal TOKEN, fake.received.last["x-vault-token"]
    end
    assert_equal "Vault redirected GET [name withheld] to http://127.0.0.1:#{@vaults.last.port}; following it.",
                 logger.entries.last.message.to_s
  end

  def test_a_followed_redirects_paths_are_logged_with_sensitive_logging_on_but_never_its_query
    logger = HkdfGuardTest::RecordingLogger.new
    fake = vault
    fake.on("GET", "/v1/from") { [307, { "Location" => "/v1/to?token=secret" }, ""] }
    fake.json("GET", "/v1/to", { "data" => {} })
    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::ROOT) do
      client(fake, follow_redirects: true, logger: logger).read("from")
    end

    assert_equal "Vault redirected GET /v1/from to http://127.0.0.1:#{fake.port}/v1/to; following it.",
                 logger.entries.last.message.to_s
  end

  def test_refuses_redirects_it_wont_follow
    error, = redirect_error(307, "/v1/to", follow: false)

    assert_equal "307: redirect error: redirects are disabled", error.message
    assert_equal "/v1/to", error.redirect_location.path
    assert_equal "this redirect status is not followed", redirect_error(303, "/v1/to").first.reason
    assert_equal "could not read the redirect location", redirect_error(302, "").first.reason
    assert_equal "could not read the redirect location", redirect_error(302, "http://[bad").first.reason
    # L32 (second review): an opaque location parses as absolute with no host; it raised NoMethodError.
    %w[https:evil.example http:evil.example https:/v1/to].each do |opaque|
      assert_equal "could not read the redirect location", redirect_error(307, opaque, follow: true).first.reason,
                   opaque
    end
    other = vault

    assert_equal "the redirect would send the token over unencrypted http",
                 redirect_error(302, "http://vault.example.com/v1/to").first.reason
    assert_equal "at most one redirect is allowed", begin
      fake = vault
      fake.on("GET", "/v1/from") { [302, { "Location" => "#{other.address}/v1/again" }, ""] }
      other.on("GET", "/v1/again") { [302, { "Location" => "/v1/more" }, ""] }
      assert_raises(V::VaultRedirectError) do
        client(fake, follow_redirects: true, redirect_hosts: [other.address]).read("from")
      end.reason
    end
  end

  def test_a_redirect_to_another_host_is_refused_before_anything_is_sent_there
    other = vault.json("GET", "/v1/to", { "data" => { "landed" => true } })
    [other.address, "//127.0.0.1:#{other.port}/v1/to", "http://localhost:#{@vaults.first.port}/v1/to"]
      .each_with_index do |location, index|
      fake = vault
      fake.on("GET", "/v1/from") { [307, { "Location" => index.zero? ? "#{location}/v1/to" : location }, ""] }
      error = assert_raises(V::VaultRedirectError, location) do
        client(fake, follow_redirects: true).read("from")
      end

      assert_equal "the redirect goes to another host than Vault's address, and redirect_hosts doesn't list it",
                   error.reason
    end
    assert_empty other.received
  end

  def test_redirect_hosts_lists_where_else_a_redirect_may_go
    other = vault.json("GET", "/v1/to", { "data" => { "landed" => true } })
    fake = vault.on("GET", "/v1/from") { [307, { "Location" => "#{other.address}/v1/to" }, ""] }

    assert client(fake, follow_redirects: true, redirect_hosts: [URI(other.address)]).read("from").data["landed"]
    assert_equal TOKEN, other.received.last["x-vault-token"]
    refusal = lambda do |hosts|
      assert_raises(ArgumentError) { C.new(@protector, V::VaultClientOptions.new(redirect_hosts: hosts)) }.message
    end

    ["https://h/path", "h:8200", "https://u:p@h", "https://h?q", "ftp://h", "https://exa mple"].each do |host|
      assert_equal "A redirect host must be scheme://host[:port], with nothing after it.", refusal.call([host]), host
    end
    assert_equal "redirect_hosts must be an Array.", refusal.call("https://h")
    options = V::VaultClientOptions.new(redirect_hosts: ["https://h"])

    refute_same options.redirect_hosts, options.dup.redirect_hosts
  end

  # Only a client on a unix socket can require https and still be sent an http redirect.
  def test_a_redirect_to_plain_http_is_refused_when_https_is_required
    options = V::VaultClientOptions.new(address: "unix:///run/agent.sock", require_https: true, follow_redirects: true)
    client = C.new(@protector, options)
    request = C::Request.new("GET", URI("http://localhost/v1/from"), {})
    response = V::HttpTransport::Response.new(status: 307, reason: "", body: +"",
                                              headers: { "location" => "http://localhost/v1/to" })
    error = assert_raises(V::VaultRedirectError) { client.send(:redirect_target, response, request, 1) }

    assert_equal "the redirect would send the token over unencrypted http", error.reason
  end

  def test_refuses_a_downgrade
    fake = vault(ssl_context: VaultTest::FakeVault.ssl_context(VaultTest::Certs.server))
    plain = vault
    fake.on("GET", "/v1/from") { [302, { "Location" => "#{plain.address}/v1/to" }, ""] }
    tls = V::VaultTlsOptions.new(server_certificate_pem: VaultTest::Certs.ca.pem)
    client = C.new(@protector, V::VaultClientOptions.new(address: fake.address, follow_redirects: true, tls: tls))

    assert_equal "the redirect would cause a protocol downgrade", assert_raises(V::VaultRedirectError) {
      client.read("from")
    }.reason
  end

  def test_allow_unencrypted_http_allows_a_redirect_there
    fake, client = redirecting(302, "http://localhost.invalid/v1/to", allow_unencrypted_http: true)

    assert_raises(V::HttpRequestError) { client.read("from") }
    assert_equal 1, fake.received.size
  end

  # Addresses and settings

  def test_address_rules
    refusal = ->(address, **settings) { assert_raises(ArgumentError) { C.new(@protector, V::VaultClientOptions.new(address: address, **settings)) }.message }

    assert_equal "Vault's address is required.", refusal.call(nil)
    assert_match(/isn't a URI/, refusal.call("https://exa mple"))
    assert_match(/isn't absolute/, refusal.call("/relative"))
    assert_match(/must be https; http is allowed only on a loopback address .*, or with allow_unencrypted_http/,
                 refusal.call("http://vault.example.com"))
    assert_match(/must not hold credentials/, refusal.call("https://u:p@vault.example.com"))
    assert_match(/names no socket/, refusal.call("unix:///"))
    assert_match(/names no socket/, refusal.call("unix://C:/"))
    socket = ->(address) { C.send(:base_address, V::VaultClientOptions.new(address: address)).last }

    assert_equal "/var/run/vault.sock", socket.call("unix:///var/run/vault.sock")
    # A Windows socket keeps its drive, written either way.
    assert_equal "C:/run/vault agent.sock", socket.call("unix://C:/run/vault%20agent.sock")
    assert_equal "d:/run/vault.sock", socket.call("unix:///d:/run/vault.sock")
    assert_kind_of C,
                   C.new(@protector,
                         V::VaultClientOptions.new(address: "http://vault.example.com", allow_unencrypted_http: true))
    assert_kind_of C, C.new(@protector, V::VaultClientOptions.new(address: URI("https://vault.example.com/prefix/")))
    assert_raises(ArgumentError) { C.new(nil) }
    assert_kind_of C, C.new(@protector)
  end

  def test_setting_rules
    fake = vault
    refusal = ->(**settings) { assert_raises(ArgumentError) { C.new(@protector, V::VaultClientOptions.new(address: fake.address, **settings)) }.message }

    assert_equal "The request timeout must not be negative.", refusal.call(request_timeout: -1)
    assert_equal "MaxResponseBytes must be positive.", refusal.call(max_response_bytes: 0)
    assert_equal "The retry waits must not be negative.",
                 refusal.call(retry_options: V::VaultRetryOptions.new(retry_wait_min: -1))
    assert_match(/non-printable/, refusal.call(namespace: "a\u0001"))
    assert_match(/holds no PEM-encoded certificate/,
                 refusal.call(tls: V::VaultTlsOptions.new(server_certificate_pem: "x")))
    assert_kind_of C, C.new(@protector, V::VaultClientOptions.new(address: fake.address, namespace: ""))
  end

  def test_a_switch_is_true_or_false_never_a_string
    fake = vault
    %i[allow_unencrypted_http follow_redirects enforce_read_your_writes_consistency].each do |switch|
      ["false", 0, nil].each do |value|
        error = assert_raises(ArgumentError, "#{switch}: #{value.inspect}") do
          C.new(@protector, V::VaultClientOptions.new(address: fake.address, switch => value))
        end

        assert_equal "#{switch} must be true or false, not a #{value.class}.", error.message
      end
    end
    ["false", 0].each do |value|
      error = assert_raises(ArgumentError) do
        C.new(@protector, V::VaultClientOptions.new(address: fake.address,
                                                    tls: V::VaultTlsOptions.new(insecure_skip_verify: value)))
      end

      assert_equal "insecure_skip_verify must be true or false, not a #{value.class}.", error.message
    end
    unset = V::VaultTlsOptions.new(insecure_skip_verify: nil)

    assert_kind_of C, C.new(@protector, V::VaultClientOptions.new(address: fake.address, tls: unset))
  end

  def test_a_path_prefix_is_kept
    fake = vault.json("GET", "/proxy/v1/x", { "data" => { "via" => "proxy" } })

    assert_equal "proxy",
                 C.new(@protector, V::VaultClientOptions.new(address: "#{fake.address}/proxy/")).read("x").data["via"]
  end

  def test_over_a_unix_socket
    dir = Dir.mktmpdir
    path = File.join(dir, "agent.sock")
    server = UNIXServer.new(path)
    thread = Thread.new do
      socket = server.accept
      head = +""
      head << socket.gets("\r\n") until head.end_with?("\r\n\r\n")
      socket.write("HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"data\":{\"via\":\"u\"}}")
      socket.close
      head
    end
    client = C.new(@protector, V::VaultClientOptions.new(address: "unix://#{path}"))

    assert_equal "u", client.read("x").data["via"]
    assert_match(%r{\AGET /v1/x HTTP/1.1\r\n}, thread.value)
    assert_match(/^Host: localhost/i, thread.value)
  ensure
    server&.close
    FileUtils.rm_rf(dir) if dir
  end

  # Helpers for the generated methods

  def test_generated_method_helpers
    assert_equal "a%2Fb%20c", C.escape_path_segment("a/b c")
    assert_raises(ArgumentError) { C.escape_path_segment("a/../b", "path") }
    assert_raises(ArgumentError) { C.escape_path_segment("..", "path") }
    # L33 (second review): an empty segment was sent escaped ("/" as %2F); the generic methods refuse it.
    %w[/ a//b /a a/].each do |empty|
      assert_equal "A path parameter can't have an empty segment (path).",
                   assert_raises(ArgumentError, empty) { C.escape_path_segment(empty, "path") }.message
    end
    assert_equal "team%2Fkv", C.escape_path_segment("team/kv")
    assert_equal "A path parameter can't be empty (path).", assert_raises(ArgumentError) {
      C.escape_path_segment("", "path")
    }.message
    assert_equal "A path parameter can't be empty (name).", assert_raises(ArgumentError) {
      C.escape_name_segment(nil, "name")
    }.message
    assert_equal "caf%C3%A9", C.escape_name_segment("café")
    assert_match(/names one path segment/, assert_raises(ArgumentError) do
      C.escape_name_segment("victim/rotate", "name")
    end.message)
    assert_raises(ArgumentError) { C.escape_name_segment("a\\b") }
    assert_match(/relative path segment/, assert_raises(ArgumentError) { C.escape_name_segment(".") }.message)
    assert_equal "kv", C.mount_path_or(V::VaultRequestOptions.new(mount_path: "/kv/"), "secret")
    assert_equal "secret", C.mount_path_or(V::VaultRequestOptions.new(mount_path: "/"), "secret")
    assert_equal "secret", C.mount_path_or(nil, "secret")
    assert_equal [%w[a 1]], C.query_parameters(V::VaultRequestOptions.new(query_parameters: { a: 1 }))
    assert_empty C.query_parameters(nil)
    assert_equal(%w[true false 5 x], [true, false, 5, "x"].map { |value| C.format_query_value(value) })
  end
end
