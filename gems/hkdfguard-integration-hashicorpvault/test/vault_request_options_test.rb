# frozen_string_literal: true

require "test_helper"

class VaultRequestOptionsTest < Minitest::Test
  V = VaultTest::V
  M = V::RequestModifiers

  def test_defaults
    options = V::VaultRequestOptions.new

    assert_nil options.token
    assert_equal V::ReplicationForwardingMode::NONE, options.replication_forwarding_mode
    assert_equal "x", options.with(mount_path: "x").mount_path
  end

  def test_merge_keeps_what_isnt_set
    base = M.new(user_agent: "ua", token: :client, namespace: "ns", mfa_credentials: ["m1"], response_wrapping_ttl: 5,
                 replication_forwarding_mode: :always, custom_headers: { "a" => ["1"] }, request_callbacks: [:r1],
                 response_callbacks: [:s1])

    assert_same base, base.merge(nil)
    merged = base.merge(V::VaultRequestOptions.new(namespace: "", response_wrapping_ttl: 0))

    assert_equal [:client, "ns", ["m1"], 5, :always, { "a" => ["1"] }, [:r1], [:s1], "ua"],
                 [merged.token, merged.namespace, merged.mfa_credentials, merged.response_wrapping_ttl,
                  merged.replication_forwarding_mode, merged.custom_headers, merged.request_callbacks,
                  merged.response_callbacks, merged.user_agent]
    assert_predicate merged, :frozen?
  end

  # L34 (second review): a request's TTL is checked as the client's setter checks it; a negative one
  # replaced the client's and sent the response unwrapped.
  def test_merge_refuses_a_wrapping_ttl_the_setter_would
    base = M.new(response_wrapping_ttl: 5)
    [-1, "60", :sixty].each do |ttl|
      error = assert_raises(ArgumentError, ttl.inspect) { base.merge(V::VaultRequestOptions.new(response_wrapping_ttl: ttl)) }

      assert_equal "The wrapping TTL must be a non-negative number of seconds.", error.message
    end
    assert_equal 60, base.merge(V::VaultRequestOptions.new(response_wrapping_ttl: 60)).response_wrapping_ttl
  end

  def test_merge_overrides_and_adds
    base = M.new(token: :client, namespace: "ns", mfa_credentials: ["m1"],
                 custom_headers: { "a" => ["1"], "b" => ["2"] }, request_callbacks: [:r1], response_callbacks: [:s1])
    request = V::VaultRequestOptions.new(token: :request, namespace: "other", mfa_credentials: ["m2"],
                                         response_wrapping_ttl: 30, replication_forwarding_mode: :inconsistent,
                                         custom_headers: { "A" => "x" }, request_callbacks: [:r2],
                                         response_callbacks: [:s2])
    merged = base.merge(request)

    assert_equal :request, merged.token
    assert_equal "other", merged.namespace
    assert_equal %w[m1 m2], merged.mfa_credentials
    assert_equal 30, merged.response_wrapping_ttl
    assert_equal :inconsistent, merged.replication_forwarding_mode
    assert_equal({ "a" => ["x"], "b" => ["2"] }, merged.custom_headers)
    assert_equal %i[r1 r2], merged.request_callbacks
    assert_equal %i[s1 s2], merged.response_callbacks
  end

  def test_refusals
    base = M.new
    refusal = ->(**options) { assert_raises(ArgumentError) { base.merge(V::VaultRequestOptions.new(**options)) }.message }

    assert_equal "The namespace 'a\nb' contains non-printable characters.", refusal.call(namespace: "a\nb")
    assert_equal "An MFA credential must be non-empty printable ASCII.", refusal.call(mfa_credentials: [""])
    assert_equal "An MFA credential must be non-empty printable ASCII.", refusal.call(mfa_credentials: [nil])
    assert_equal "A custom header must have a name of letters, digits and !#$%&'*+-.^_`|~ only.",
                 refusal.call(custom_headers: { "a b" => "x" })
    assert_equal "The custom header 'X-Vault-Token' isn't allowed: the 'X-Vault-' prefix is for the client's own use.",
                 refusal.call(custom_headers: { "X-Vault-Token" => "x" })
    assert_equal "The custom header 'a' has no values.", refusal.call(custom_headers: { "a" => nil })
    assert_match(/\AA value of the custom header 'a' is null or holds a character other than printable ASCII/,
                 refusal.call(custom_headers: { "a" => "x\r\nInjected: 1" }))
    assert_match(/custom header 'a'/, refusal.call(custom_headers: { "a" => [nil] }))
    assert_raises(ArgumentError) { M.check_namespace(5) }
    assert_empty M.validate_custom_headers(nil)
  end
end
