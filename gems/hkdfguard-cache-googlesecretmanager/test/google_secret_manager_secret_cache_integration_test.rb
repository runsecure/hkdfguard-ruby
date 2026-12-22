# frozen_string_literal: true

require "test_helper"
require "open3"
require "securerandom"
require_relative "../../../test/support/expected_secret"

# Real reads of a secret the caller provides, with the application default credentials gcloud gives
# (gcloud auth application-default login):
#
#   gcloud auth application-default login
#   HKDFGUARD_TEST_GOOGLE_SECRET_NAME=projects/{project}/secrets/{secret} \
#   bundle exec rake test:cache-googlesecretmanager
#
# Without HKDFGUARD_TEST_GOOGLE_SECRET_NAME every test here is reported as skipped - never as passed.
# The principal needs only secretmanager.versions.access on that secret; the tests never list, create,
# alter or delete a secret.
#
# To check what the secret holds, set HKDFGUARD_TEST_GOOGLE_SECRET_JSON to the JSON object its latest
# version is expected to hold: the whole value and each member, read as "name#key", are then compared
# with it.
class GoogleSecretManagerSecretCacheIntegrationTest < Minitest::Test
  Expected = HkdfGuardTest::ExpectedSecret
  SECRET_NAME_VARIABLE = "HKDFGUARD_TEST_GOOGLE_SECRET_NAME"
  EXPECTED_JSON_VARIABLE = "HKDFGUARD_TEST_GOOGLE_SECRET_JSON"

  # A token from gcloud, for these tests only; an application would use googleauth.
  class GcloudCredential
    def token(_scope)
      @token ||= begin
        output, status = Open3.capture2(Gem.win_platform? ? "gcloud.cmd" : "gcloud", "auth", "application-default",
                                        "print-access-token")
        raise "gcloud auth application-default print-access-token failed." unless status.success?

        output.strip
      end
    end
  end

  def setup
    resource = ENV.fetch(SECRET_NAME_VARIABLE, "")
    if resource.empty?
      skip "Set #{SECRET_NAME_VARIABLE} to projects/{project}/secrets/{secret} to run Secret Manager cache " \
           "integration tests."
    end

    _, project, _, @name = resource.split("/")
    @cache = HkdfGuard::Cache::GoogleSecretManagerSecretCache.new(project, GcloudCredential.new,
                                                                  HkdfGuardTest::Secrets.ring)
  end

  def test_decrypt_reveals_the_secret
    assert_operator @cache.max_decrypted_length(@name), :positive?
    value = @cache.decrypt_bytes(@name).read

    refute_empty value
  ensure
    HkdfGuard::ArrayUtility.zero_memory(value) if value
  end

  def test_decrypt_reveals_the_expected_whole_value_and_every_key
    expected = Expected.read(EXPECTED_JSON_VARIABLE)
    skip "Set #{EXPECTED_JSON_VARIABLE} to check a secret's contents." if expected.nil?

    Expected.members(expected).each do |key, value|
      assert_equal value, @cache.decrypt("#{@name}##{key}"), "Nothing (or something else) is stored under '#{key}'."
    end

    assert_nil @cache.decrypt("#{@name}#no-such-key")
    Expected.assert_whole_value(self, expected, @cache.decrypt(@name))
  end

  def test_decrypt_of_a_secret_that_does_not_exist_is_nil
    assert_nil @cache.decrypt("hkdfguard-missing-#{SecureRandom.hex(16)}")
  end
end
