# frozen_string_literal: true

require "test_helper"

class VaultOptionsTest < Minitest::Test
  V = VaultTest::V
  Response = V::HttpTransport::Response

  def response(status) = Response.new(status: status, reason: "", headers: {}, body: nil, truncated: false)

  def test_user_agent
    assert_match %r{\AHkdfGuard.Integration.HashiCorpVault/\d+\.\d+\.\d+ \(.+; .+; Ruby #{RUBY_VERSION}\)\z}, V::VaultUserAgent.value
    assert_same V::VaultUserAgent.value, V::VaultUserAgent.value
    assert_equal "", V::VaultUserAgent.library_version({})
    assert_equal "HkdfGuard.Integration.HashiCorpVault/0.0.0 (Linux x; arm; Ruby 3)",
                 V::VaultUserAgent.create(nil, "Linux\u00e9x", "arm", "3")
    assert_equal "HkdfGuard.Integration.HashiCorpVault/0.0.0 (a b; c; Ruby 3)",
                 V::VaultUserAgent.create("", "a\nb", "c", "3")
  end

  def test_retry_defaults
    options = V::VaultRetryOptions.new

    assert_equal [1, 1.5, 2], [options.retry_wait_min, options.retry_wait_max, options.retry_max]
    assert_nil options.check_retry
    assert_nil options.backoff
  end

  def test_default_retry_policy
    policy = V::VaultRetryOptions.method(:default_retry_policy)

    [0, 412, 429, 500, 502, 503].each { |status| assert policy.call(response(status), nil), "status #{status}" }
    [200, 400, 403, 404, 501].each { |status| refute policy.call(response(status), nil), status.to_s }
    assert policy.call(nil, nil)
    assert policy.call(nil, V::HttpRequestError.new("refused"))
    certificate = begin
      begin
        raise OpenSSL::SSL::SSLError, "certificate verify failed"
      rescue OpenSSL::SSL::SSLError
        raise V::HttpRequestError, "failed"
      end
    rescue V::HttpRequestError => e
      e
    end

    refute policy.call(nil, certificate)
  end

  def test_linear_jitter_backoff
    backoff = V::VaultRetryOptions.method(:linear_jitter_backoff)

    assert_equal 3, backoff.call(1, 1, 2, nil)
    assert_equal 2, backoff.call(1, 0.5, 1, nil)
    wait = backoff.call(1, 1.5, 1, nil)

    assert_operator wait, :>=, 2
    assert_operator wait, :<, 3
  end

  def test_rate_limiter
    clock = VaultTest::Clock.new
    waits = []
    limiter = V::VaultRateLimiter.new(2, 2, clock: clock, sleeper: waits.method(:<<))

    assert_equal [2, 2], [limiter.requests_per_second, limiter.burst]
    2.times { limiter.wait }

    assert_empty waits
    limiter.wait

    assert_equal [0.5], waits
    clock.advance(10)
    limiter.wait

    assert_equal [0.5], waits
  end

  def test_rate_limiter_returns_an_interrupted_turn
    clock = VaultTest::Clock.new
    interrupted = true
    limiter = V::VaultRateLimiter.new(1, 1, clock: clock, sleeper: ->(_) { raise Interrupt if interrupted })
    limiter.wait

    assert_raises(Interrupt) { limiter.wait }
    interrupted = false
    waits = []
    limiter.instance_variable_set(:@sleeper, waits.method(:<<))
    limiter.wait

    assert_equal [1.0], waits
  end

  def test_rate_limiter_sleeps_by_default
    limiter = V::VaultRateLimiter.new(1000, 1)
    2.times { limiter.wait }

    assert_equal 1000, limiter.requests_per_second
  end

  def test_rate_limiter_refusals
    [0, -1, Float::INFINITY, Float::NAN, "1"].each do |rate|
      assert_equal "The rate must be a positive number.", assert_raises(ArgumentError) {
        V::VaultRateLimiter.new(rate, 1)
      }.message
    end
    assert_equal "The burst must be at least 1.", assert_raises(ArgumentError) { V::VaultRateLimiter.new(1, 0) }.message
  end

  def test_log_events
    logger = HkdfGuardTest::RecordingLogger.new
    V::Log.retrying(logger, "GET", "/v1/x", "503", 1, 2, 1.5)
    V::Log.following_redirect(logger, "GET", "/v1/x", URI("https://other/v1/x"))
    V::Log.certificate_verification_skipped(logger)
    V::Log.certificate_verification_skipped(nil)

    assert_equal [1, 2, 3], logger.event_ids
    assert_equal "Vault request GET [name withheld] failed (503); retry 1 of 2 in 1.5s.", logger.entries[0].message.to_s
    assert_equal "Vault redirected GET [name withheld] to https://other:443; following it.",
                 logger.entries[1].message.to_s
    assert_match(/\AVault's TLS certificate is not being verified/, logger.entries[2].message.to_s)
    assert_equal [Logger::WARN, Logger::INFO, Logger::WARN], logger.entries.map(&:severity)
  end
end
