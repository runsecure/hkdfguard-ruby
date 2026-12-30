# frozen_string_literal: true

require "test_helper"
require "rbconfig"
require "tmpdir"
require_relative "../../../test/support/slow_peers"

class AzureCredentialsTest < Minitest::Test
  C = HkdfGuard::Cache
  SCOPE = "https://vault.azure.net/.default"
  NOW = Time.at(1_800_000_000)

  def setup
    @dir = Dir.mktmpdir
    @now = NOW
    @clock = -> { @now }
    @servers = []
  end

  def teardown
    @servers.each(&:close)
    FileUtils.remove_entry(@dir)
  end

  # An "az" that appends its arguments to calls.txt and runs body (Ruby) to answer.
  def cli(body, **)
    script = File.join(@dir, "az.rb")
    File.write(script, <<~RUBY)
      File.open(File.join(#{@dir.dump}, "calls.txt"), "a") { |f| f.puts(ARGV.join(" ")) }
      #{body}
    RUBY
    C::AzureCliCredential.new(command: [RbConfig.ruby, script], clock: @clock, **)
  end

  def cli_calls = File.readlines(File.join(@dir, "calls.txt"), chomp: true)

  def test_the_cli_gives_a_token_cached_until_five_minutes_before_it_expires
    credential = cli("require 'json'; print({ accessToken: 'cli-token', expires_on: #{NOW.to_i + 3600} }.to_json)")

    assert_equal "cli-token", credential.token(SCOPE)
    @now = NOW + 3299

    assert_equal "cli-token", credential.token(SCOPE)
    assert_equal ["account get-access-token --output json --scope #{SCOPE}"], cli_calls
    @now = NOW + 3300
    credential.token(SCOPE)
    credential.token("https://management.azure.com/.default")

    assert_equal 3, cli_calls.size
    assert_inspect_hides credential, "cli-token"
    assert_inspect_hides credential.instance_variable_get(:@tokens), "cli-token"
    assert_equal "#<HkdfGuard::Cache::AzureTokenCache 2 scopes>", credential.instance_variable_get(:@tokens).inspect
  end

  def test_the_cli_passes_the_tenant_and_reads_the_older_expiry
    expires = (NOW + 3600).strftime("%Y-%m-%d %H:%M:%S.%6N")
    credential = cli("print(%({\"accessToken\":\"old\",\"expiresOn\":\"#{expires}\"}))",
                     tenant_id: "contoso.onmicrosoft.com")

    assert_equal "old", credential.token(SCOPE)
    @now = NOW + 3000

    assert_equal "old", credential.token(SCOPE)
    assert_equal ["account get-access-token --output json --scope #{SCOPE} --tenant contoso.onmicrosoft.com"], cli_calls
  end

  def test_cli_failures_are_credential_errors
    {
      "warn 'ERROR: Please run az login'; exit 1" => "az account get-access-token failed: ERROR: Please run az login",
      "print 'nope'" => "The Azure CLI's answer isn't an access token.",
      "print '{\"accessToken\":\"\",\"expires_on\":1}'" => "The Azure CLI gave no access token.",
      "print '{\"accessToken\":\"t\",\"expiresOn\":\"soon\"}'" => "The Azure CLI's answer isn't an access token.",
      "print '[]'" => "The Azure CLI's answer isn't an access token.",
      # Second-review nit: Infinity raised a raw FloatDomainError.
      "print '{\"accessToken\":\"t\",\"expires_on\":1e400}'" => "The Azure CLI's answer isn't an access token."
    }.each do |body, message|
      error = assert_raises(C::AzureCredentialError, body) { cli(body).token(SCOPE) }

      assert_equal message, error.message
    end
  end

  def test_a_cli_that_hangs_or_is_missing_is_a_credential_error
    error = assert_raises(C::AzureCredentialError) { cli("sleep 30", timeout: 0.5).token(SCOPE) }

    assert_equal "az account get-access-token took more than 0.5 seconds.", error.message
    missing = C::AzureCliCredential.new(command: File.join(@dir, "no-such-az"))
    error = assert_raises(C::AzureCredentialError) { missing.token(SCOPE) }

    assert_match(/\AThe Azure CLI couldn't be run \(.+\); install it and run az login\.\z/, error.message)
  end

  def test_scopes_and_arguments_are_checked
    credential = C::AzureCliCredential.new(command: File.join(@dir, "never-run"))

    ["https://vault.azure.net", "--scope", "https://a b/.default", "http://vault.azure.net/.default", nil,
     "https://vault.azure.net/.default --tenant x"].each do |scope|
      assert_raises(ArgumentError, scope.inspect) { credential.token(scope) }
    end
    cli = File.join(@dir, "az")
    assert_raises(ArgumentError) { C::AzureCliCredential.new(command: cli, tenant_id: "--debug x") }
    assert_raises(ArgumentError) { C::AzureCliCredential.new(command: cli, timeout: 0) }
  end

  def test_the_cli_is_never_looked_up_in_path
    ["az", "./az", "bin/az", ["az", "/usr/bin/az"], [], nil, "", :az].each do |command|
      error = assert_raises(ArgumentError, command.inspect) { C::AzureCliCredential.new(command: command) }
      assert_equal "The Azure CLI must be given by its absolute path, such as /usr/bin/az: it is never looked up in " \
                   "PATH.", error.message
    end
    assert_raises(ArgumentError) { C::AzureCliCredential.new }
  end

  def test_what_the_cli_or_the_endpoint_says_stays_on_one_line_and_short
    error = assert_raises(C::AzureCredentialError) do
      cli("$stderr.print(\"no\\n2026 INFO forged\\e[2J\" + 'x' * 5000); exit 1").token(SCOPE)
    end
    shown = error.message.delete_prefix("az account get-access-token failed: ")

    assert_operator shown, :start_with?, "no?2026 INFO forged?[2J"
    assert_equal 1024, shown.length

    fake = server.on("GET", "/t") { [400, {}, "no\r\n2026 INFO forged\e[2J\xFF#{'x' * 5000}"] }
    error = assert_raises(C::AzureCredentialError) { managed("#{fake.address}/t").token(SCOPE) }

    assert_operator error.message, :start_with?, "The managed identity endpoint refused a token: 400 Bad Request " \
                                                 "no??2026 INFO forged?[2J?xxx"
    assert_operator error.message.length, :<, 600
  end

  def managed(endpoint, **) = C::ManagedIdentityCredential.new(env: {}, imds_endpoint: endpoint, clock: @clock, **)

  def test_an_endpoint_that_sends_without_end_is_cut_off
    fake = server.on("GET", "/t") { [200, {}, "x" * ((64 * 1024) + 1)] }

    assert_equal "The managed identity endpoint's answer is longer than 65536 bytes.",
                 assert_raises(C::AzureCredentialError) { managed("#{fake.address}/t").token(SCOPE) }.message

    peer = HkdfGuardTest::SlowPeer.endless_line("HTTP/1.1 200 OK\r\nX-Long: ", 1024 * 1024)
    error = assert_raises(C::AzureCredentialError) { managed("http://127.0.0.1:#{peer.port}/t").token(SCOPE) }

    assert_match(/status line and headers are longer than 65536 bytes/, error.message)
  ensure
    peer&.close
  end

  def test_an_endpoint_that_trickles_its_answer_times_out
    peer = HkdfGuardTest::SlowPeer.new do |socket|
      socket.write("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
      loop { socket.write("x") && sleep(0.1) }
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = assert_raises(C::AzureCredentialError) do
      managed("http://127.0.0.1:#{peer.port}/t", timeout: 0.5).token(SCOPE)
    end

    assert_equal "No managed identity endpoint answered (it took more than 0.5 seconds).", error.message
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 5
  ensure
    peer&.close
  end

  def server = HkdfGuardTest::FakeVault.new.tap { |s| @servers << s }

  def token_answer(token = "mi-token", expires_on = NOW.to_i + 86_400)
    [200, { "Content-Type" => "application/json" },
     JSON.generate("access_token" => token, "expires_on" => expires_on.to_s, "resource" => "https://vault.azure.net")]
  end

  def test_managed_identity_from_app_services_endpoint
    fake = server.on("GET", "/msi/token") { token_answer }
    env = { "IDENTITY_ENDPOINT" => "#{fake.address}/msi/token", "IDENTITY_HEADER" => "secret-header" }
    credential = C::ManagedIdentityCredential.new(env: env, client_id: "abc", clock: @clock)

    assert_equal "mi-token", credential.token(SCOPE)
    assert_equal "mi-token", credential.token(SCOPE)
    assert_equal 1, fake.received.size
    request = fake.received.first

    assert_equal "api-version=2019-08-01&resource=https%3A%2F%2Fvault.azure.net&client_id=abc", request.query
    assert_equal "secret-header", request["x-identity-header"]
  end

  def test_managed_identity_keeps_only_its_two_variables_and_shows_none
    fake = server.on("GET", "/msi/token") { token_answer }
    env = { "IDENTITY_ENDPOINT" => "#{fake.address}/msi/token", "IDENTITY_HEADER" => "secret-header",
            "DATABASE_PASSWORD" => "hunter2" }
    credential = C::ManagedIdentityCredential.new(env: env, clock: @clock)
    env["IDENTITY_HEADER"] = "changed"
    credential.token(SCOPE)

    assert_equal "secret-header", fake.received.first["x-identity-header"]
    refute_includes credential.instance_variables, :@env
    assert_inspect_hides credential, "mi-token", "secret-header", "hunter2"
    assert_equal "#<HkdfGuard::Cache::ManagedIdentityCredential>", credential.to_s
  end

  def test_managed_identity_from_imds_and_refreshed
    fake = server.on("GET", "/metadata/identity/oauth2/token") { token_answer("t#{fake.received.size}") }
    credential = C::ManagedIdentityCredential.new(env: { "IDENTITY_ENDPOINT" => "only half" }, clock: @clock,
                                                  imds_endpoint: "#{fake.address}/metadata/identity/oauth2/token")

    assert_equal "t1", credential.token(SCOPE)
    @now = NOW + 86_400

    assert_equal "t2", credential.token(SCOPE)
    assert_equal "api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net", fake.received.first.query
    assert_equal "true", fake.received.first["metadata"]
  end

  def test_managed_identity_failures_are_credential_errors
    fake = server.on("GET", "/refused") { [400, {}, '{"error":"invalid_request","error_description":"No identity."}'] }
    fake.on("GET", "/no-token") { [200, {}, '{"expires_on":"1"}'] }.on("GET", "/bad") { [200, {}, "<html>"] }
    fake.on("GET", "/no-expiry") { [200, {}, '{"access_token":"t"}'] }.on("GET", "/array") { [200, {}, "[1]"] }
    credential = ->(path) { C::ManagedIdentityCredential.new(env: {}, imds_endpoint: "#{fake.address}#{path}") }

    error = assert_raises(C::AzureCredentialError) { credential.call("/refused").token(SCOPE) }

    assert_equal 'The managed identity endpoint refused a token: 400 Bad Request {"error":"invalid_request",' \
                 '"error_description":"No identity."}', error.message
    assert_equal "The managed identity endpoint gave no access token.",
                 assert_raises(C::AzureCredentialError) { credential.call("/no-token").token(SCOPE) }.message
    %w[/bad /no-expiry /array].each do |path|
      assert_equal "The managed identity endpoint's answer isn't an access token.",
                   assert_raises(C::AzureCredentialError) { credential.call(path).token(SCOPE) }.message
    end
    # Fails at once on every system; Windows retries a refused connection for as long as the timeout below.
    fake.on("GET", "/cut") { :close }

    assert_match(/\ANo managed identity endpoint answered \((?!it took more than).+\)\.\z/,
                 assert_raises(C::AzureCredentialError) { credential.call("/cut").token(SCOPE) }.message)
    gone = server
    address = gone.address
    gone.close
    error = assert_raises(C::AzureCredentialError) do
      C::ManagedIdentityCredential.new(env: {}, imds_endpoint: "#{address}/t", timeout: 2).token(SCOPE)
    end

    assert_match(/\ANo managed identity endpoint answered \(.+\)\.\z/, error.message)
  end
end
