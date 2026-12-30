# frozen_string_literal: true

require "test_helper"

class VaultClientOptionsTest < Minitest::Test
  V = VaultTest::V
  O = V::VaultClientOptions

  def from(env, protector = nil) = O.from_environment(protector, env: env)
  def refusal(env, protector = nil) = assert_raises(HkdfGuard::FormatError) { from(env, protector) }.message

  def test_defaults
    options = O.new

    assert_equal "https://127.0.0.1:8200", options.address.to_s
    assert_equal [false, 60, 16 * 1024 * 1024, false, false], [options.allow_unencrypted_http, options.request_timeout,
                                                               options.max_response_bytes, options.follow_redirects,
                                                               options.enforce_read_your_writes_consistency]
    assert_nil options.token
    assert_raises(ArgumentError) { O.new(nope: 1) }
  end

  def test_copies_are_deep_enough
    options = O.new(request_timeout: 5)
    copy = options.dup
    copy.tls.server_name = "x"
    copy.retry_options.retry_max = 9

    assert_nil options.tls.server_name
    assert_equal 2, options.retry_options.retry_max
  end

  def test_reads_the_environment
    protector, = VaultTest.protector
    env = { "VAULT_ADDR" => "https://a:8200", "VAULT_AGENT_ADDR" => "unix:///run/agent.sock",
            "VAULT_CLIENT_TIMEOUT" => "1m30s", "VAULT_RATE_LIMIT" => "2.5:4", "VAULT_DISABLE_REDIRECTS" => "true",
            "VAULT_NAMESPACE" => "team/prod", "VAULT_TOKEN" => "hvs.env", "VAULT_SKIP_VERIFY" => "1",
            "VAULT_CACERT" => "/ca.pem", "VAULT_CACERT_BYTES" => "pem", "VAULT_CAPATH" => "/cas",
            "VAULT_CLIENT_CERT" => "/c.pem", "VAULT_CLIENT_KEY" => "/k.pem",
            "VAULT_TLS_SERVER_NAME" => "vault.internal", "VAULT_RETRY_WAIT_MIN" => "500ms",
            "VAULT_RETRY_WAIT_MAX" => "2s", "VAULT_MAX_RETRIES" => "-1" }
    options = O.from_environment(protector, env: env, allow_insecure_from_environment: true,
                                            allow_ca_from_environment: true)

    assert_equal "unix:///run/agent.sock", options.address.to_s
    assert_equal 90, options.request_timeout
    assert_equal [2.5, 4], [options.rate_limiter.requests_per_second, options.rate_limiter.burst]
    refute options.follow_redirects
    assert_equal "team/prod", options.namespace
    assert_equal "hvs.env", protector.decrypt(options.token.token)
    tls = options.tls

    assert tls.insecure_skip_verify
    assert_equal ["/ca.pem", "pem", "/cas", "/c.pem", "/k.pem", "vault.internal"],
                 [tls.server_certificate_file, tls.server_certificate_pem, tls.server_certificate_directory,
                  tls.client_certificate_file, tls.client_certificate_key_file, tls.server_name]
    assert_equal [1/2r, 2, -1], [options.retry_options.retry_wait_min, options.retry_options.retry_wait_max,
                                 options.retry_options.retry_max]
  end

  def test_verification_is_turned_off_only_when_the_caller_allows_it
    env = { "VAULT_SKIP_VERIFY" => "true" }

    assert_match(/VAULT_SKIP_VERIFY.*allow_insecure_from_environment/, refusal(env))
    assert O.from_environment(env: env, allow_insecure_from_environment: true).tls.insecure_skip_verify
    refute from({ "VAULT_SKIP_VERIFY" => "false" }).tls.insecure_skip_verify
  end

  def test_certificate_authorities_come_from_the_environment_only_when_the_caller_allows_it
    %w[VAULT_CACERT VAULT_CACERT_BYTES VAULT_CAPATH].each do |name|
      env = { name => "secret-value" }

      [false, nil, "false"].each do |allow|
        message = assert_raises(HkdfGuard::FormatError) { O.from_environment(env: env, allow_ca_from_environment: allow) }
                  .message

        assert_match(/\A#{name} would replace the certificate authorities.*allow_ca_from_environment/, message)
        refute_includes message, "secret-value"
      end
      assert_equal [name], O.from_environment(env: env, allow_ca_from_environment: true).tls.environment_ca_variables
    end
    refute from({ "VAULT_CACERT" => "" }).tls.allow_ca_from_environment
    assert O.from_environment(env: {}, allow_ca_from_environment: true).tls.allow_ca_from_environment
  end

  def test_certificate_authorities_from_the_environment_are_logged
    protector, = VaultTest.protector
    logger = HkdfGuardTest::RecordingLogger.new
    options = O.from_environment(env: { "VAULT_CACERT_BYTES" => VaultTest::Certs.ca.pem },
                                 allow_ca_from_environment: true)
    V::VaultClient.new(protector, options, logger: logger)

    assert_equal [4], logger.event_ids
    assert_equal "The certificate authorities Vault's TLS certificate may chain to come from the environment " \
                 "(VAULT_CACERT_BYTES): whoever can set it chooses which server is trusted as Vault.",
                 logger.entries.last.message.to_s
  end

  def test_requiring_https_refuses_http_on_loopback_too
    protector, = VaultTest.protector
    make = ->(**settings) { V::VaultClient.new(protector, O.new(**settings)) }
    refusal = ->(**settings) { assert_raises(ArgumentError) { make.call(**settings) }.message }

    assert make.call(address: "http://127.0.0.1:8200")
    assert_equal "Vault's address 'http://127.0.0.1:8200' must be https: require_https is set, which refuses http on " \
                 "a loopback address too.", refusal.call(address: "http://127.0.0.1:8200", require_https: true)
    assert make.call(address: "https://127.0.0.1:8200", require_https: true)
    assert make.call(address: "unix:///run/agent.sock", require_https: true)
    assert_equal "allow_unencrypted_http and require_https can't both be set.",
                 refusal.call(allow_unencrypted_http: true, require_https: true)
    assert_equal "require_https must be true or false, not a String.", refusal.call(require_https: "true")
    refute O.new.require_https
  end

  def test_empty_and_unset_are_alike
    options = from({ "VAULT_ADDR" => "", "VAULT_TOKEN" => "hvs.x", "VAULT_DISABLE_REDIRECTS" => "false" })

    assert_equal O::DEFAULT_ADDRESS, options.address.to_s
    assert_nil options.token
    assert_nil options.rate_limiter
    assert_equal 1, from({ "VAULT_RATE_LIMIT" => "0.5" }).rate_limiter.burst
    assert_equal 10, from({ "VAULT_RATE_LIMIT" => "10" }).rate_limiter.burst
  end

  def test_refusals_never_quote_the_value
    assert_equal "Configuration error: could not convert the VAULT_ADDR environment variable's value: " \
                 "Expected an absolute URI.",
                 refusal({ "VAULT_ADDR" => "secret-host" })
    assert_match(/VAULT_ADDR.*Expected an absolute URI/, refusal({ "VAULT_ADDR" => "https://user:pw@ho st" }))
    assert_match(/VAULT_CLIENT_TIMEOUT/, refusal({ "VAULT_CLIENT_TIMEOUT" => "5" }))
    assert_match(/VAULT_RATE_LIMIT/, refusal({ "VAULT_RATE_LIMIT" => "x" }))
    assert_match(/VAULT_RATE_LIMIT/, refusal({ "VAULT_RATE_LIMIT" => "inf" }))
    # Float warns that 1e400 is out of range (it is Infinity), which is the point here.
    verbose = $VERBOSE
    $VERBOSE = nil
    begin
      assert_match(/VAULT_RATE_LIMIT.*positive number/, refusal({ "VAULT_RATE_LIMIT" => "1e400" }))
    ensure
      $VERBOSE = verbose
    end

    assert_match(/VAULT_SKIP_VERIFY.*Expected a boolean/, refusal({ "VAULT_SKIP_VERIFY" => "yes" }))
    assert_match(/VAULT_DISABLE_REDIRECTS/, refusal({ "VAULT_DISABLE_REDIRECTS" => "yes" }))
    assert_match(/VAULT_MAX_RETRIES/, refusal({ "VAULT_MAX_RETRIES" => "two" }))
    assert_equal "VAULT_NAMESPACE contains non-printable characters.", refusal({ "VAULT_NAMESPACE" => "a\tb" })
    protector, = VaultTest.protector

    assert_equal "VAULT_TOKEN isn't a token: printable ASCII, with no spaces.",
                 refusal({ "VAULT_TOKEN" => "a b" }, protector)
    refute_match(/secret-host/, refusal({ "VAULT_ADDR" => "secret-host" }))
  end

  def test_reads_env_by_default
    assert_kind_of O, O.from_environment
  end
end
