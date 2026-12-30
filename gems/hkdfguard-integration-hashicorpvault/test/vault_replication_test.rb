# frozen_string_literal: true

require "test_helper"

class VaultReplicationTest < Minitest::Test
  V = VaultTest::V
  R = V::VaultReplication
  KEY = "hmac-key"

  def state(cluster = "c1", local = 1, replicated = 2, key: KEY, hmac: nil)
    text = "v1:#{cluster}:#{local}:#{replicated}"
    hmac ||= OpenSSL::HMAC.hexdigest("SHA256", key, text)
    ["#{text}:#{hmac}"].pack("m0")
  end

  def test_parses_a_state
    parsed = V::VaultReplicationState.parse(state("c1", 10, 20), KEY)

    assert_equal ["c1", 10, 20], [parsed.cluster, parsed.local_index, parsed.replicated_index]
    assert_equal "c1", V::VaultReplicationState.parse(state(hmac: "")).cluster
  end

  def test_refuses_what_isnt_a_state
    refusal = ->(raw, key = nil) { assert_raises(HkdfGuard::FormatError) { V::VaultReplicationState.parse(raw, key) }.message }

    assert_equal "Could not decode the replication state: it isn't base64.", refusal.call("!!")
    assert_equal "Could not decode the replication state: it isn't base64.", refusal.call("a=b")
    assert_equal "Invalid replication state header format.", refusal.call(["nocolon"].pack("m0"))
    assert_equal "Invalid replication state header HMAC 'zz'.", refusal.call(["v1:c:1:2:zz"].pack("m0"))
    assert_equal "Invalid replication state header HMAC (mismatch).", refusal.call(state, "other")
    assert_equal "Invalid replication state header HMAC (mismatch).", refusal.call(state(hmac: "ab"), KEY)
    assert_equal "Invalid replication state header format.", refusal.call(["v2:c:1:2:"].pack("m0"))
    assert_equal "Invalid replication state header format.", refusal.call(["v1::1:2:"].pack("m0"))
    assert_equal "Invalid replication state header format.", refusal.call(["v1:c:1:"].pack("m0"))
    assert_equal "Invalid local index in replication state header.", refusal.call(["v1:c:-1:2:"].pack("m0"))
    assert_equal "Invalid replicated index in replication state header.", refusal.call(["v1:c:1:#{2**64}:"].pack("m0"))
    assert_raises(ArgumentError) { V::VaultReplicationState.parse(nil) }
  end

  def test_compare
    assert_equal 1, R.compare(state("c", 2, 2), state("c", 1, 2))
    assert_equal(-1, R.compare(state("c", 1, 1), state("c", 1, 2)))
    assert_equal 0, R.compare(state("c", 2, 1), state("c", 1, 2))
    assert_raises(HkdfGuard::FormatError) { R.compare(state("a"), state("b")) }
  end

  def test_merge
    newer = state("c", 5, 5)
    older = state("c", 1, 1)
    sideways = state("c", 6, 0)

    assert_equal [newer], R.merge_replication_states([], newer)
    assert_equal [newer], R.merge_replication_states([older, older, older], newer)
    assert_equal [newer], R.merge_replication_states([older], newer)
    assert_equal [newer], R.merge_replication_states([newer], older)
    assert_equal [newer, sideways].sort, R.merge_replication_states([sideways], newer)
    assert_equal [newer], R.merge_replication_states(["junk"], newer)
    assert_raises(ArgumentError) { R.merge_replication_states([], nil) }
  end

  def test_callbacks
    seen = []
    record = R.record_replication_state { |value| seen << value }
    response = V::HttpTransport::Response.new(status: 200, reason: "OK", headers: { "x-vault-index" => "a, b" },
                                              body: "", truncated: false)
    record.call(nil, response)
    record.call(nil, V::HttpTransport::Response.new(status: 200, reason: "OK", headers: {}, body: "", truncated: false))

    assert_equal ["a", nil], seen
    assert_raises(ArgumentError) { R.record_replication_state }
    request = V::VaultClient::Request.new("GET", URI("http://x"), {})
    R.require_replication_states("s1", "s2").call(request)

    assert_equal %w[s1 s2], request.headers["x-vault-index"]
    assert_equal "s1", request["X-Vault-Index"]
    assert_nil request["X-Missing"]
  end

  def test_state_cache
    cache = V::ReplicationStateCache.new
    response = ->(value) { V::HttpTransport::Response.new(status: 200, reason: "", headers: value ? { "x-vault-index" => value } : {}, body: "", truncated: false) }
    cache.record(response.call(nil))
    cache.record(response.call(""))
    cache.record(response.call("x" * 513))
    cache.record(response.call("junk"))

    assert_empty cache.snapshot
    cache.record(response.call(state("c", 1, 1)))
    copy = cache.clone
    cache.record(response.call(state("c", 2, 2)))

    assert_equal [state("c", 2, 2)], cache.snapshot
    assert_equal [state("c", 1, 1)], copy.snapshot
  end
end
