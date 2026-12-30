# frozen_string_literal: true

require "test_helper"
require "securerandom"
require_relative "../../../test/support/expected_secret"

# Real reads of a secret the caller provides, with a token from the Azure CLI (az login), or from
# the host's managed identity when HKDFGUARD_TEST_AZURE_CREDENTIAL=managed-identity:
#
#   az login
#   HKDFGUARD_TEST_AZURE_SECRET_ID=https://{vault}.vault.azure.net/secrets/{name} \
#   bundle exec rake test:cache-azurekeyvault
#
# Without HKDFGUARD_TEST_AZURE_SECRET_ID every test here is reported as skipped - never as passed. The
# principal needs only get on secrets (the Key Vault Secrets User role); the tests never list, create,
# alter or delete a secret.
#
# To check what the secret holds, set HKDFGUARD_TEST_AZURE_SECRET_JSON to the JSON object it is
# expected to hold: the whole value and each member, read as "name#key", are then compared with it.
# Set HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS=true as well when the vault also holds each member as a
# secret of its own, named by its key; those are then read and compared too.
class AzureKeyVaultSecretCacheIntegrationTest < Minitest::Test
  Cache = HkdfGuard::Cache::AzureKeyVaultSecretCache
  Expected = HkdfGuardTest::ExpectedSecret
  SECRET_ID_VARIABLE = "HKDFGUARD_TEST_AZURE_SECRET_ID"
  EXPECTED_JSON_VARIABLE = "HKDFGUARD_TEST_AZURE_SECRET_JSON"
  SEPARATE_SECRETS_VARIABLE = "HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS"

  def setup
    id = ENV.fetch(SECRET_ID_VARIABLE, "")
    skip "Set #{SECRET_ID_VARIABLE} to a secret's identifier to run Key Vault cache integration tests." if id.empty?

    uri = URI(id)
    @name = uri.path.split("/")[2]
    credential = if ENV["HKDFGUARD_TEST_AZURE_CREDENTIAL"] == "managed-identity"
                   HkdfGuard::Cache::ManagedIdentityCredential.new
                 else
                   HkdfGuard::Cache::AzureCliCredential.new(command: azure_cli)
                 end
    @cache = Cache.new("https://#{uri.host}", credential, HkdfGuardTest::Secrets.ring)
  end

  # The CLI on this developer's PATH, which the credential itself never searches.
  def azure_cli
    name = Gem.win_platform? ? "az.cmd" : "az"
    ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).map { |dir| File.expand_path(name, dir) }
       .find { |path| File.executable?(path) } || flunk("The Azure CLI isn't on PATH.")
  end

  def expected
    Expected.read(EXPECTED_JSON_VARIABLE) || skip("Set #{EXPECTED_JSON_VARIABLE} to check a secret's contents.")
  end

  def test_decrypt_reveals_the_secret
    assert_operator @cache.max_decrypted_length(@name), :positive?
    value = @cache.decrypt(@name)

    refute_empty value
  ensure
    HkdfGuard::ArrayUtility.zero_memory(value) if value
  end

  def test_decrypt_reveals_the_expected_whole_value_and_every_key
    expected = self.expected

    Expected.members(expected).each do |key, value|
      assert_equal value, @cache.decrypt("#{@name}##{key}"), "Nothing (or something else) is stored under '#{key}'."
    end

    assert_nil @cache.decrypt("#{@name}#no-such-key")
    Expected.assert_whole_value(self, expected, @cache.decrypt(@name))
  end

  def test_each_key_is_also_a_secret_of_its_own_holding_the_same_value
    expected = self.expected
    unless ENV[SEPARATE_SECRETS_VARIABLE] == "true"
      skip "Set #{SEPARATE_SECRETS_VARIABLE}=true to read each key as a secret."
    end

    Expected.members(expected).each do |key, value|
      assert Cache.valid_secret_name?(key), "'#{key}' can't be a Key Vault secret name."
      assert_equal value, @cache.decrypt(key)
      assert_equal value, @cache.decrypt(key.upcase)
    end
  end

  def test_decrypt_of_a_secret_that_does_not_exist_is_nil
    assert_nil @cache.decrypt("hkdfguard-missing-#{SecureRandom.hex(16)}")
  end
end
