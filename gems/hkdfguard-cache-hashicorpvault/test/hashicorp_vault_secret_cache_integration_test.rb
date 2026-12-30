# frozen_string_literal: true

require "test_helper"
require "securerandom"

# Real reads of a secret the caller provides, in a KV version 2 engine mounted at "secret" (a dev
# server's default), with a token the caller provides:
#
#   vault kv put secret/hkdfguard/test value=s3cret
#   HKDFGUARD_TEST_VAULT_ADDR=https://127.0.0.1:8200 HKDFGUARD_TEST_VAULT_TOKEN=... \
#   HKDFGUARD_TEST_VAULT_CACERT=/path/to/vault-ca.pem HKDFGUARD_TEST_VAULT_SECRET_NAME=hkdfguard/test#value \
#   bundle exec rake test:cache-hashicorpvault
#
# Without HKDFGUARD_TEST_VAULT_SECRET_NAME and HKDFGUARD_TEST_VAULT_TOKEN every test here is reported as
# skipped - never as passed. HKDFGUARD_TEST_VAULT_CACERT is needed only for a server certificate OpenSSL's
# default store doesn't trust. The token needs only read on that secret's path; the tests never list,
# write or delete.
#
# To check what the secret holds, not just that it holds something, set HKDFGUARD_TEST_VAULT_SECRET_JSON
# to the JSON object of keys it is expected to hold: each is then read as "path#key", the path being
# HKDFGUARD_TEST_VAULT_SECRET_NAME's, and compared with it.
class HashiCorpVaultSecretCacheIntegrationTest < Minitest::Test
  C = HkdfGuard::Cache
  V = HkdfGuard::Integration::HashiCorpVault
  SECRET_NAME_VARIABLE = "HKDFGUARD_TEST_VAULT_SECRET_NAME"
  EXPECTED_JSON_VARIABLE = "HKDFGUARD_TEST_VAULT_SECRET_JSON"

  def setup
    @name = ENV.fetch(SECRET_NAME_VARIABLE, "")
    token = ENV.fetch("HKDFGUARD_TEST_VAULT_TOKEN", "")
    if @name.empty? || token.empty?
      skip "Set #{SECRET_NAME_VARIABLE} (with HKDFGUARD_TEST_VAULT_ADDR and HKDFGUARD_TEST_VAULT_TOKEN) to a " \
           "secret's path#key to run Vault cache integration tests."
    end

    ring = HkdfGuardTest::Secrets.ring
    protector = ring.create_protector(C::HashiCorpVaultSecretCache::TOKEN_PURPOSE)
    ca = ENV.fetch("HKDFGUARD_TEST_VAULT_CACERT", "")
    tls = ca.empty? ? nil : V::VaultTlsOptions.new(server_certificate_pem: File.binread(ca))
    @cache = C::HashiCorpVaultSecretCache.new(
      ENV.fetch("HKDFGUARD_TEST_VAULT_ADDR", "https://127.0.0.1:8200"),
      V::StaticVaultToken.protect(protector, token.dup), protector, ring,
      C::HashiCorpVaultSecretCacheOptions.new(tls: tls)
    )
  end

  def test_decrypt_reveals_the_secret
    assert_operator @cache.max_decrypted_length(@name), :positive?
    value = @cache.decrypt(@name)

    refute_empty value
  ensure
    HkdfGuard::ArrayUtility.zero_memory(value) if value
  end

  def test_decrypt_reveals_every_key_the_secret_holds
    expected = ENV.fetch(EXPECTED_JSON_VARIABLE, "")
    skip "Set #{SECRET_NAME_VARIABLE} and #{EXPECTED_JSON_VARIABLE} to check a secret's keys." if expected.empty?

    path = @name.split("#", 2).first
    JSON.parse(expected).each do |key, value|
      next if value.is_a?(Hash) || value.is_a?(Array)

      assert_equal value.is_a?(String) ? value : JSON.generate(value), @cache.decrypt("#{path}##{key}"),
                   "Nothing (or something else) is stored under '#{path}##{key}'."
    end
    assert_nil @cache.decrypt("#{path}#no-such-key")
  end

  def test_decrypt_of_a_secret_that_does_not_exist_is_nil
    assert_nil @cache.decrypt("hkdfguard/missing-#{SecureRandom.hex(16)}")
  end
end
