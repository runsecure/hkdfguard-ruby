# frozen_string_literal: true

require "test_helper"

# A token protected once stops decrypting when the ring retires the key it was protected under,
# failing every request until restart. keep_current, and protect given the ring, have it encrypted
# again on each rotation, before the old key can retire.
class StaticVaultTokenRotationTest < Minitest::Test
  V = VaultTest::V
  S = VaultTest::S
  TOKEN = VaultTest::TOKEN

  def setup
    @ring = S.retiring_ring
    @protector = @ring.create_protector(V::VaultClient::TOKEN_PURPOSE)
  end

  def teardown = @ring.close

  def test_a_token_protected_once_fails_once_its_key_retires_naming_the_cause
    token = V::StaticVaultToken.protect(@protector, +TOKEN)
    rotate_and_retire
    error = assert_raises(HkdfGuard::InvalidOperationError) { decrypt(token) }

    assert_match(/no longer holds/, error.message)
    refute_includes error.message, token.token
    assert_nil error.cause
  end

  def test_protect_with_the_ring_keeps_the_token_decrypting
    token = V::StaticVaultToken.protect(@protector, +TOKEN, key_ring: @ring)
    first = token.token
    3.times do
      rotate_and_retire

      assert_equal TOKEN, decrypt(token)
    end

    refute_equal first, token.token
    assert_predicate token.token, :frozen?
    assert_includes token.token, "::v#{@ring.current_version}::"
  end

  def test_keep_current_on_a_logins_token
    # As the client's JSON reader makes a login's client_token.
    token = V::StaticVaultToken.new(@protector.encrypt(+TOKEN))

    assert_same token, token.keep_current(@protector, @ring)
    GC.start
    rotate_and_retire

    assert_equal TOKEN, decrypt(token)
  end

  def test_keep_current_leaves_a_token_the_protector_cant_decrypt
    other = @ring.create_protector("another purpose")
    token = V::StaticVaultToken.new(other.encrypt(+TOKEN)).keep_current(@protector, @ring)
    before = token.token

    assert_match(/isn't protected by/, assert_raises(HkdfGuard::InvalidOperationError) { decrypt(token) }.message)
    assert S.rotate(@ring)
    assert_equal before, token.token
  end

  def test_keep_current_refusals
    token = V::StaticVaultToken.protect(@protector, +TOKEN)

    assert_raises(ArgumentError) { token.keep_current(nil, @ring) }
    assert_raises(ArgumentError) { token.keep_current(@protector, nil) }
  end

  def test_from_environment_with_the_ring
    env = { "VAULT_TOKEN" => "hvs.from-env" }
    options = V::VaultClientOptions.from_environment(@protector, env: env, key_ring: @ring)
    rotate_and_retire

    assert_equal "hvs.from-env", decrypt(options.token)
  end

  def test_a_client_still_reads_after_its_tokens_key_retires
    fake = VaultTest::FakeVault.new
    fake.json("GET", "/v1/secret/data/app", { "data" => {} })
    token = V::StaticVaultToken.protect(@protector, +TOKEN, key_ring: @ring)
    client = V::VaultClient.new(@protector, V::VaultClientOptions.new(address: fake.address, token: token))
    rotate_and_retire
    client.read("secret/data/app")

    assert_equal TOKEN, fake.received.first["x-vault-token"]
  ensure
    fake&.close
  end

  private

  # Rotates until version 1 has retired.
  def rotate_and_retire
    2.times { assert S.rotate(@ring) }

    refute_includes @ring.versions, 1
  end

  def decrypt(token)
    buffer = V::VaultHttp.decrypt_token(@protector, token.token)
    buffer.read
  ensure
    buffer&.close
  end
end
