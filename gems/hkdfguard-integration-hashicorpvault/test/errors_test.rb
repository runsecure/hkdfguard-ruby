# frozen_string_literal: true

require "test_helper"

class VaultErrorsTest < Minitest::Test
  V = VaultTest::V
  URI_WITH_QUERY = URI("https://user:pw@vault.example.com:8200/v1/auth/approle/login?secret_id=s#frag")

  def create(body, status: 403, reason: "Forbidden")
    V::VaultResponseError.create(status, reason, body, "GET", URI_WITH_QUERY)
  end

  def test_lists_vaults_errors
    error = create('{"errors":["permission denied","another"]}')

    assert_equal "403 Forbidden: permission denied, another", error.message
    assert_equal ["permission denied", "another"], error.errors
    assert_predicate error.errors, :frozen?
    assert_nil error.raw_response_bytes
    assert_equal 403, error.status_code
    assert_equal "GET", error.request_method
    assert_equal "https://vault.example.com:8200/v1/auth/approle/login", error.request_uri.to_s
    assert_kind_of HkdfGuard::Error, error
  end

  def test_what_vault_or_a_proxy_says_stays_on_one_line_in_the_message
    said = "denied\r\n2026-01-01 INFO forged\e[2J\u202E"
    error = create(JSON.generate("errors" => [said, "b"]), reason: "For\nbidden\xFF".b)

    assert_equal "403 For?bidden?: denied??2026-01-01 INFO forged?[2J?, b", error.message
    assert_equal [said, "b"], error.errors
    assert_equal "403 a?b", create("", reason: "a\nb").message
  end

  def test_a_long_error_list_is_cut_in_the_message_and_kept_whole
    errors = ["e" * 40_000, "f" * 40_000]
    error = create(JSON.generate("errors" => errors))
    shown = error.message.delete_prefix("403 Forbidden: ")
    joined = errors.join(", ")
    limit = V::VaultHttp::MAX_ERROR_BODY_BYTES

    assert shown.start_with?(joined.byteslice(0, limit)), "the message keeps the first #{limit} bytes"
    assert_match(/\.\.\. \(#{joined.bytesize - limit} more bytes, in errors\)\z/, shown)
    assert_operator shown.bytesize, :<, limit + 50
    assert_equal errors, error.errors
  end

  def test_reads_a_single_error
    assert_equal "400 Bad Request: bad thing",
                 create('{"error":"bad thing"}', status: 400, reason: "Bad Request").message
    assert_equal ["bad thing"], create('{"errors":[],"error":"bad thing"}').errors
    assert_equal ["bad thing"], create('{"errors":["a",1],"error":"bad thing"}').errors
  end

  def test_keeps_a_body_that_isnt_an_error_list
    ["<html>proxy</html>", '{"errors":[1]}', '{"error":""}', '{"error":5}', "[1]", '{"errors":"x"}',
     "\xFF"].each do |body|
      error = create(body)

      assert_equal "403 Forbidden: the response isn't Vault's error list (#{body.bytesize} bytes, in " \
                   "raw_response_bytes)",
                   error.message
      assert_empty error.errors
      assert_equal body.b, error.raw_response_bytes
    end
  end

  def test_an_empty_body_is_just_the_status
    [nil, ""].each do |body|
      error = create(body, status: 503, reason: nil)

      assert_equal "503 503", error.message
      assert_nil error.raw_response_bytes
    end
    assert_equal "500 500", create("", status: 500, reason: "").message
  end

  def test_redirect_error
    error = V::VaultRedirectError.new(307, "redirects are disabled", URI("https://other:8200/v1/x?token=t"), "PUT",
                                      URI_WITH_QUERY)

    assert_equal "307: redirect error: redirects are disabled", error.message
    assert_equal "redirects are disabled", error.reason
    assert_equal "https://other:8200/v1/x", error.redirect_location.to_s
    assert_equal "PUT", error.request_method
    assert_equal 307, error.status_code
    assert_nil V::VaultRedirectError.new(301, "r", nil, "GET", URI_WITH_QUERY).redirect_location
  end

  def test_timeout_is_a_timeout
    assert_kind_of Timeout::Error, V::VaultTimeoutError.new("late")
    assert_kind_of HkdfGuard::Error, V::VaultTimeoutError.new("late")
    assert_nil V::HttpRequestError.new("x").status_code
  end
end
