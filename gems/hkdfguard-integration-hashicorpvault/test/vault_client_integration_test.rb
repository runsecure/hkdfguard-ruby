# frozen_string_literal: true

require "test_helper"
require "securerandom"

# The client against a real Vault dev server, which these tests write to - a KV version 2 engine at
# "secret" (a dev server's default), under hkdfguard-client-test/:
#
#   HKDFGUARD_TEST_VAULT_ADDR=https://127.0.0.1:8200 HKDFGUARD_TEST_VAULT_TOKEN=... \
#   HKDFGUARD_TEST_VAULT_CACERT=/path/to/vault-ca.pem bundle exec rake test:integration-hashicorpvault
#
# Without HKDFGUARD_TEST_VAULT_TOKEN, or with an address that isn't loopback, every test here is reported
# as skipped - never as passed. HKDFGUARD_TEST_VAULT_CACERT, given as VaultTlsOptions#server_certificate_pem,
# is needed only for a server certificate OpenSSL's default store doesn't trust. (Not as
# server_certificate_file: a dev server writes it to a folder of the user's, which TrustedFile refuses by
# default.)
class VaultClientIntegrationTest < Minitest::Test
  V = VaultTest::V
  TEST_FOLDER = "hkdfguard-client-test"

  def setup
    token = ENV.fetch("HKDFGUARD_TEST_VAULT_TOKEN", "")
    address = ENV.fetch("HKDFGUARD_TEST_VAULT_ADDR", "https://127.0.0.1:8200")
    if token.empty?
      skip "Set HKDFGUARD_TEST_VAULT_TOKEN (and HKDFGUARD_TEST_VAULT_ADDR) to a Vault dev server's " \
           "to run Vault client integration tests."
    end
    unless V::VaultHttp.loopback?(URI(address))
      skip "The Vault client integration tests write secrets: HKDFGUARD_TEST_VAULT_ADDR must be a dev server " \
           "on loopback."
    end

    protector, = VaultTest.protector(V::VaultClient::TOKEN_PURPOSE)
    ca = ENV.fetch("HKDFGUARD_TEST_VAULT_CACERT", "")
    tls = V::VaultTlsOptions.new(server_certificate_pem: ca.empty? ? nil : File.binread(ca))
    @client = V::VaultClient.new(protector, V::VaultClientOptions.new(
                                              address: address, tls: tls,
                                              token: V::StaticVaultToken.protect(protector, token.dup)
                                            ))
    @secret = V::VaultRequestOptions.new(mount_path: "secret")
  end

  def test_health_is_read_without_a_token
    @client.clear_token

    assert @client.system.read_health_status.data["initialized"]
  end

  def test_a_secret_is_written_read_listed_and_deleted_through_the_generated_api
    name = SecureRandom.hex(16)
    path = "#{TEST_FOLDER}/#{name}"
    secrets = @client.secrets

    written = secrets.kv_v2_write(path, V::Schema::KvV2WriteRequest.new(data: { "password" => "s3cret", "n" => 7 }),
                                  @secret)
    read = secrets.kv_v2_read(path, @secret)
    listed = secrets.kv_v2_list(TEST_FOLDER, @secret)
    secrets.kv_v2_delete_metadata_and_all_versions(path, @secret)

    assert_equal 1, written.data.version
    assert_equal({ "password" => "s3cret", "n" => 7 }, read.data.data)
    assert_includes listed.data.keys, name
    error = assert_raises(V::VaultResponseError) { secrets.kv_v2_read(path, @secret) }

    assert V::VaultClient.error_status?(error, 404)
  end

  def test_the_generic_methods_reach_any_path
    path = "secret/data/#{TEST_FOLDER}/#{SecureRandom.hex(16)}"

    @client.write(path, { "data" => { "k" => "v" } })
    read = @client.read(path)
    @client.delete(path.sub("/data/", "/metadata/"))

    assert_equal "v", read.data["data"]["k"]
  end

  def test_a_wrapped_response_is_unwrapped_with_its_protected_token
    path = "#{TEST_FOLDER}/#{SecureRandom.hex(16)}"
    @client.secrets.kv_v2_write(path, V::Schema::KvV2WriteRequest.new(data: { "k" => "wrapped" }), @secret)

    wrapped = @client.secrets.kv_v2_read(path, @secret.with(response_wrapping_ttl: 60))
    unwrapped = @client.unwrap(wrapped.wrap_info.token, data_type: V::Schema::KvV2ReadResponse)
    @client.secrets.kv_v2_delete_metadata_and_all_versions(path, @secret)

    assert_nil wrapped.data
    assert_instance_of V::StaticVaultToken, wrapped.wrap_info.token
    assert_equal "wrapped", unwrapped.data.data["k"]
  end

  def test_a_token_created_is_protected_and_works
    created = @client.auth.token_create(V::Schema::TokenCreateRequest.new(policies: ["default"], ttl: "5m"))
    child = @client.clone
    child.token = created.auth.client_token

    looked_up = child.auth.token_look_up_self
    child.auth.token_revoke_self

    assert_instance_of V::StaticVaultToken, created.auth.client_token
    assert_includes looked_up.data["policies"], "default"
  end
end
