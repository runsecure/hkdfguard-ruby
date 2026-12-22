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
    assert_equal "Vault redirected GET /v1/from to http://127.0.0.1:#{@vaults.last.port}/v1/to; following it.",
                 logger.entries.last.message.to_s
  end

  def test_refuses_redirects_it_wont_follow
    error, = redirect_error(307, "/v1/to", follow: false)

    assert_equal "307: redirect error: redirects are disabled", error.message
    assert_equal "/v1/to", error.redirect_location.path
    assert_equal "this redirect status is not followed", redirect_error(303, "/v1/to").first.reason
    assert_equal "could not read the redirect location", redirect_error(302, "").first.reason
    assert_equal "could not read the redirect location", redirect_error(302, "http://[bad").first.reason
    other = vault

    assert_equal "the redirect would send the token over unencrypted http",
                 redirect_error(302, "http://vault.example.com/v1/to").first.reason
    assert_equal "at most one redirect is allowed", begin
      fake = vault
      fake.on("GET", "/v1/from") { [302, { "Location" => "#{other.address}/v1/again" }, ""] }
      other.on("GET", "/v1/again") { [302, { "Location" => "/v1/more" }, ""] }
      assert_raises(V::VaultRedirectError) { client(fake, follow_redirects: true).read("from") }.reason
    end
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
