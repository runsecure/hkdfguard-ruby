# frozen_string_literal: true

require "test_helper"

class VaultHttpTest < Minitest::Test
  V = VaultTest::V
  H = V::VaultHttp

  def test_tokens
    assert H.valid_token?("hvs.abc!~")
    refute H.valid_token?("")
    refute H.valid_token?("has space")
    refute H.valid_token?("tab\t")
    refute H.valid_token?("é")
    refute H.valid_token?(nil)
  end

  def test_paths
    %w[a a/b secret kv/team-a x.y/z_1].each { |path| assert H.valid_path?(path), "path #{path}" }
    ["", "/a", "a/", "a//b", ".", "a/..", "a b", "a?b", "a%2f", nil, "é"].each do |path|
      refute H.valid_path?(path), path.inspect
    end
    refute H.valid_path_segment?(nil)
    refute H.valid_path_segment?("..")
  end

  def test_api_base
    assert_equal "https://vault.example.com:8200/v1/", H.api_base("https://vault.example.com:8200").to_s
    assert_equal "https://vault.example.com/proxy/v1/", H.api_base(URI("https://vault.example.com/proxy//")).to_s
    assert_equal "http://127.0.0.1:8200/v1/", H.api_base("http://127.0.0.1:8200/").to_s
    assert_equal "http://[::1]:8200/v1/", H.api_base("http://[::1]:8200").to_s
  end

  def test_api_base_refusals
    refusal = ->(address) { assert_raises(ArgumentError) { H.api_base(address) }.message }

    assert_equal "Vault's address (not shown: it can't be read as scheme://host) isn't absolute, e.g. " \
                 "https://vault.example.com:8200.", refusal.call("/relative")
    assert_equal "Vault's address (not shown beyond its scheme, 'admin') must be https; http is allowed only on a " \
                 "loopback " \
                 "address (a local Vault Agent or dev server), since every request carries a token.",
                 refusal.call("admin://password@host")
    assert_match(%r{\AVault's address 'http://vault.example.com/' must be https}, refusal.call("http://vault.example.com/?q=1"))
    assert_equal "Vault's address 'https://vault.example.com/' must not hold credentials, a query or a fragment.",
                 refusal.call("https://u:p@vault.example.com/")
    assert_equal "Vault's address 'https://vault.example.com/' must not hold credentials, a query or a fragment.",
                 refusal.call("https://vault.example.com/#f")
    assert_equal "Vault's address (not shown: it can't be read as scheme://host) isn't a URI.",
                 refusal.call("https://exa mple")
    assert_equal "Vault's address is required.", refusal.call(nil)
    assert_match(/isn't absolute/, refusal.call("https:///path"))
  end

  def test_api_base_can_require_https
    refusal = ->(address) { assert_raises(ArgumentError) { H.api_base(address, require_https: true) }.message }

    assert_equal "https://127.0.0.1:8200/v1/", H.api_base("https://127.0.0.1:8200", require_https: true).to_s
    ["http://127.0.0.1:8200/", "http://[::1]:8200/", "http://localhost:8200/"].each do |address|
      assert_equal "Vault's address '#{address}' must be https: require_https is set, which refuses http on a " \
                   "loopback address too.", refusal.call(address)
    end
  end

  def test_a_secrets_mount_path_never_reaches_vaults_own_apis
    refused = ->(path, allow) { assert_raises(ArgumentError, path) { H.check_secrets_mount_path(path, allow) }.message }

    %w[secret kv/team-a system authors identity-kv kv/sys2].each do |path|
      assert H.check_secrets_mount_path(path, false)
    end
    assert_equal "The mount path 'SYS/x' has the segment 'SYS', which is Vault's own API and never where a secrets " \
                 "engine is mounted.", refused.call("SYS/x", false)
    assert_equal "The mount path 'admin/sys' has the segment 'sys', which is Vault's own API under a namespace and " \
                 "never where a secrets engine is mounted; set allow_reserved_mount_segments if one really is.",
                 refused.call("admin/sys", false)
    %w[sys auth/token identity /sys a/b/Auth a//identity/x a/sys/b].each { |path| refused.call(path, false) }
    %w[sys auth/token Identity //sys].each { |path| refused.call(path, true) }

    %w[a/b/Auth team/sys].each { |path| assert H.check_secrets_mount_path(path, true) }
    refused.call("team/sys", "false")
  end

  def test_a_secrets_path_straight_after_a_mount_never_reaches_a_namespaces_own_apis
    %w[app sys2 my/system x/authors].each { |path| assert_nil H.check_secret_path_after_mount(path, false) }
    %w[sys sys/policies/acl/x AUTH/token/create team/sys/mounts /identity/entity a/b/identity].each do |path|
      message = assert_raises(ArgumentError, path) { H.check_secret_path_after_mount(path, false) }.message

      assert_match(/has a segment that is Vault's own API/, message)
      refute_includes message, path unless path == "sys"

      assert_nil H.check_secret_path_after_mount(path, true)
    end
  end

  def test_without_query
    assert_equal "https://h/p", H.without_query(URI("https://u@h/p?q#f")).to_s
    plain = URI("https://h/p")

    assert_same plain, H.without_query(plain)
    assert_equal "x", H.without_query("x")
  end

  def test_loopback
    assert H.loopback?(URI("http://127.0.0.1"))
    assert H.loopback?(URI("http://127.5.0.1"))
    assert H.loopback?(URI("http://[::1]"))
    refute H.loopback?(URI("http://10.0.0.1"))
    refute H.loopback?(URI("http://vault.example.com"))
    refute H.loopback?("http://127.0.0.1")
    refute H.loopback?(URI("/relative"))
    assert H.loopback?(URI("http://localhost"), resolve: ->(_) { ["127.0.0.1", "::1"] })
    refute H.loopback?(URI("http://LOCALHOST"), resolve: ->(_) { ["127.0.0.1", "10.1.1.1"] })
    refute H.loopback?(URI("http://localhost"), resolve: ->(_) { [] })
    refute H.loopback?(URI("http://localhost"), resolve: ->(_) { ["not an address"] })
    refute H.loopback?(URI("http://localhost"), resolve: ->(_) { raise SocketError, "no" })
    assert H.loopback?(URI("http://localhost"))
  end

  def test_check_settings
    assert_nil H.check_settings("secret", nil, 30, 3, 0.2)
    assert_nil H.check_settings("kv/a", "team/prod", 0.5, 10, 10)
    assert_nil H.check_settings("kv/sys", nil, 30, 3, 0, allow_reserved_mount_segments: true)
    assert_raises(ArgumentError) { H.check_settings("kv/sys", nil, 30, 3, 0) }
    assert_raises(ArgumentError) { H.check_settings("sys", nil, 30, 3, 0, allow_reserved_mount_segments: true) }
    {
      ["bad path", nil, 30, 3, 0] => "The mount path 'bad path' isn't a Vault path.",
      ["secret", "a//b", 30, 3, 0] => "The namespace 'a//b' isn't a Vault path.",
      ["secret", nil, 0, 3, 0] => "The timeout must be positive.",
      ["secret", nil, "30", 3, 0] => "The timeout must be positive.",
      ["secret", nil, 30, 2, 0] => "RetryCount must be 3-10.",
      ["secret", nil, 30, 11, 0] => "RetryCount must be 3-10.",
      ["secret", nil, 30, 3.0, 0] => "RetryCount must be 3-10.",
      ["secret", nil, 30, 3, -1] => "RetryDelay must be zero to 10 seconds.",
      ["secret", nil, 30, 3, 10.5] => "RetryDelay must be zero to 10 seconds.",
      ["secret", nil, 30, 3, nil] => "RetryDelay must be zero to 10 seconds."
    }.each do |arguments, message|
      assert_equal message, assert_raises(ArgumentError) { H.check_settings(*arguments) }.message
    end
  end

  def test_request_headers
    assert_equal({ "X-Vault-Request" => "true" }, H.request_headers(nil))
    assert_equal({ "X-Vault-Request" => "true", "X-Vault-Namespace" => "ns" }, H.request_headers("ns"))
  end

  def test_retry_delay
    assert_equal 0.2 + 0.05, H.retry_delay(0.2, 0, 50).to_f
    assert_in_delta 0.8, H.retry_delay(0.2, 2, 0)
    assert_in_delta(10.1, H.retry_delay(0.2, 10, 100).to_f)
    assert_equal 0, H.retry_delay(0, 5, 0)
  end

  def test_transient
    assert H.transient?(V::HttpRequestError.new("x"))
    assert H.transient?(V::HttpRequestError.new("x", status_code: 429))
    assert H.transient?(V::HttpRequestError.new("x", status_code: 503))
    refute H.transient?(V::HttpRequestError.new("x", status_code: 501))
    refute H.transient?(V::HttpRequestError.new("x", status_code: 403))
    assert H.transient?(Timeout::Error.new)
    assert H.transient?(V::VaultTimeoutError.new)
    assert H.transient?(EOFError.new)
    refute H.transient?(HkdfGuard::FileNotFoundError.new("x"))
    refute H.transient?(ArgumentError.new)
  end

  def test_with_retries
    waits = []
    attempts = 0
    result = H.with_retries(3, 0.2, sleeper: waits.method(:<<), random: Random.new(1)) do
      attempts += 1
      raise V::HttpRequestError.new("busy", status_code: 503) if attempts < 3

      :done
    end

    assert_equal :done, result
    assert_equal 3, attempts
    assert_equal 2, waits.size
    assert_operator waits[0], :>=, 0.2
    assert_operator waits[1], :>=, 0.4
    assert_operator waits[1], :<=, 0.5
  end

  def test_with_retries_gives_up
    attempts = 0
    assert_raises(Timeout::Error) do
      H.with_retries(3, 0, sleeper: ->(_) {}) do
        attempts += 1
        raise Timeout::Error
      end
    end
    assert_equal 4, attempts

    attempts = 0
    assert_raises(V::HttpRequestError) do
      H.with_retries(3, 0, sleeper: ->(_) {}) do
        attempts += 1
        raise V::HttpRequestError.new("no", status_code: 403)
      end
    end
    assert_equal 1, attempts
    assert_raises(ArgumentError) { H.with_retries(3, 0) }
  end

  def test_with_retries_sleeps_by_default
    attempts = 0
    H.with_retries(3, 0) { (attempts += 1) < 2 ? raise(EOFError) : nil }

    assert_equal 2, attempts
  end

  def test_read_errors
    assert_equal ["a", "1", '{"b":2}'], H.read_errors('{"errors":["a",1,{"b":2}]}')
    assert_empty H.read_errors('{"errors":[]}')
    assert_empty H.read_errors('{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z"}}}')
    ["{}", '{"message":"no route"}', '{"data":{}}', '{"data":null}', '{"data":[]}', '{"data":{"metadata":null}}',
     '{"data":null,"metadata":{}}'].each { |body| assert_nil H.read_errors(body), body }
    assert_nil H.read_errors('{"errors":"x"}')
    assert_nil H.read_errors("[]")
    assert_nil H.read_errors("<html>")
    assert_nil H.read_errors("\xFF".b)
    assert_nil H.read_errors(nil)
    assert_nil H.read_errors(%({"errors":["#{'a' * H::MAX_ERROR_BODY_BYTES}"]}))
  end

  def test_decrypt_token
    protector, = VaultTest.protector
    token = H.decrypt_token(protector, protector.encrypt(+"hvs.token"))

    assert_equal "hvs.token", token.read
    token.close
  end

  def test_decrypt_token_refusals
    protector, = VaultTest.protector
    other, = VaultTest.protector
    not_protected = "The Vault token provider returned a token that isn't protected by the token protector it was " \
                    "given: hand over token_protector.encrypt(token), never the token itself."
    refusal = ->(value) { assert_raises(HkdfGuard::InvalidOperationError) { H.decrypt_token(protector, value) } }

    assert_equal "The Vault token provider returned no token.", refusal.call(nil).message
    assert_equal "The Vault token provider returned no token.", refusal.call("").message
    error = refusal.call("hvs.plain-token")

    assert_equal not_protected, error.message
    assert_nil error.cause
    assert_equal not_protected, refusal.call(other.encrypt(+"hvs.x")).message
    retired = refusal.call(protector.encrypt(+"x").sub(/::v\d+::/, "::v99::"))

    assert_match(/a key version the key ring no longer holds: retired since/, retired.message)
    assert_nil retired.cause
    assert_equal "The protected Vault token isn't a token: printable ASCII, with no spaces.",
                 refusal.call(protector.encrypt(+"has space")).message
    assert_raises(ArgumentError) { H.decrypt_token(nil, "x") }
  end
end
