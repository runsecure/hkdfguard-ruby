# frozen_string_literal: true

require "test_helper"
require "securerandom"
require_relative "../../../test/support/expected_secret"

# Real reads of a secret the caller provides, with the SDK's default credentials and region:
#
#   aws secretsmanager create-secret --name hkdfguard/test --secret-string '{"username":"app","password":"s3cret"}'
#   AWS_REGION=us-east-1 HKDFGUARD_TEST_AWS_SECRET_NAME=hkdfguard/test \
#   HKDFGUARD_TEST_AWS_SECRET_JSON='{"username":"app","password":"s3cret"}' \
#   bundle exec rake test:cache-awssecretsmanager
#
# Without HKDFGUARD_TEST_AWS_SECRET_NAME every test here is reported as skipped - never as passed. The
# principal needs only secretsmanager:GetSecretValue on that secret; the tests never list, write or delete.
#
# To check what the secret holds, set HKDFGUARD_TEST_AWS_SECRET_JSON to the JSON object it is expected
# to hold: the whole value and each member, read as "name#key", are then compared with it.
class AwsSecretsManagerSecretCacheIntegrationTest < Minitest::Test
  SECRET_NAME_VARIABLE = "HKDFGUARD_TEST_AWS_SECRET_NAME"
  EXPECTED_JSON_VARIABLE = "HKDFGUARD_TEST_AWS_SECRET_JSON"

  def setup
    @name = ENV.fetch(SECRET_NAME_VARIABLE, "")
    skip "Set #{SECRET_NAME_VARIABLE} to a secret's name to run Secrets Manager integration tests." if @name.empty?

    @cache = HkdfGuard::Cache::AwsSecretsManagerSecretCache.new(HkdfGuardTest::Secrets.ring)
  end

  def test_decrypt_reveals_the_secret
    assert_operator @cache.max_decrypted_length(@name), :positive?
    value = @cache.decrypt(@name)

    refute_empty value
  ensure
    HkdfGuard::ArrayUtility.zero_memory(value) if value
  end

  def test_decrypt_reveals_the_expected_whole_value_and_every_key
    expected = HkdfGuardTest::ExpectedSecret.read(EXPECTED_JSON_VARIABLE)
    skip "Set #{EXPECTED_JSON_VARIABLE} to check a secret's contents." if expected.nil?

    HkdfGuardTest::ExpectedSecret.members(expected).each do |key, value|
      assert_equal value, @cache.decrypt("#{@name}##{key}"), "Nothing (or something else) is stored under '#{key}'."
    end

    assert_nil @cache.decrypt("#{@name}#no-such-key")
    HkdfGuardTest::ExpectedSecret.assert_whole_value(self, expected, @cache.decrypt(@name))
  end

  def test_decrypt_of_a_secret_that_does_not_exist_is_nil
    assert_nil @cache.decrypt("hkdfguard/missing-#{SecureRandom.hex(16)}")
  end
end
