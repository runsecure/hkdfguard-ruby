# frozen_string_literal: true

require "test_helper"
require_relative "vault_client_test_case"
require_relative "generator_test"

# The generated API: that the checked-in code is what the generator makes of the checked-in spec, that
# its methods send what vault-client-go's would, and the generator's command line.
class GeneratedApiTest < Minitest::Test
  include VaultClientTestCase

  G = HkdfGuard::Integration::HashiCorpVault::Generator
  GENERATOR = File.expand_path("../generator", __dir__)
  GENERATED = G::Command::DEFAULT_OUTPUT

  def generated_from_the_spec
    G::VaultClientGenerator.generate(File.read(File.join(GENERATOR, "openapi.json")),
                                     File.read(File.join(GENERATOR, G::Command::SETTINGS_FILE_NAME)))
  end

  def test_the_generated_code_is_what_the_spec_generates
    expected = generated_from_the_spec
    on_disk = Dir[File.join(GENERATED, "**", "*.rb")].to_h do |path|
      [path.delete_prefix("#{GENERATED}/"), File.read(path, encoding: "UTF-8")]
    end

    # Regenerate with: rake vault:generate
    assert_equal expected.keys, on_disk.keys.sort
    expected.each do |path, code|
      assert_equal code, on_disk[path], "generated/#{path} differs from what openapi.json generates."
    end
  end

  def test_the_generated_api_is_the_subset_generator_json_names
    files = generated_from_the_spec
    methods = files.select { |path, _| path.end_with?("_api.rb") }
                   .transform_values { |code| code.scan(/^        def (?!initialize)(\w+)\(/).flatten }

    assert_equal %w[auth_api.rb secrets_api.rb system_api.rb], methods.keys
    assert_includes methods["auth_api.rb"], "app_role_login"
    assert_includes methods["auth_api.rb"], "token_renew_self"
    refute_includes methods["auth_api.rb"], "app_role_write_role"
    refute_includes methods["auth_api.rb"], "token_write_role"
    assert(methods["secrets_api.rb"].all? { |m| m.match?(/\A(kv_v1|kv_v2|cubbyhole|transit)_/) })
    assert_equal %w[leader_status mounts_list_secrets_engines read_health_status read_wrapping_properties rewrap
                    seal_status unwrap wrap], methods["system_api.rb"].sort
    assert_equal [35, 60, 8], methods.values.map(&:size)
    assert_equal 77, files.keys.grep(%r{\Aschema/}).size
  end

  def test_a_secrets_method_never_reaches_vaults_own_apis
    fake = vault.json("GET", "/v1/team%2Fsys/data/x", { "data" => { "data" => {} } })
    fake.json("GET", "/v1/kv-v1/sys%2Fx", { "data" => {} })
    secrets = client(fake).secrets
    mount = ->(path, **settings) { V::VaultRequestOptions.new(mount_path: path, **settings) }

    ["sys", "/auth/token/", "admin/sys", "ns/Identity"].each do |path|
      assert_raises(ArgumentError, path) { secrets.kv_v2_read("x", mount.call(path)) }
    end
    %w[sys/policies/acl/x team/auth/token].each do |path|
      assert_raises(ArgumentError, path) { secrets.kv_v1_read(path) }
      assert_raises(ArgumentError, path) { secrets.kv_v1_read(path, mount.call("admin")) }
    end
    assert_raises(ArgumentError) { secrets.kv_v2_read("x", mount.call("sys", allow_reserved_mount_segments: true)) }
    assert_empty fake.received

    allowed = mount.call(nil, allow_reserved_mount_segments: true)
    secrets.kv_v2_read("x", allowed.with(mount_path: "team/sys"))
    secrets.kv_v1_read("sys/x", allowed)

    assert_equal 2, fake.received.size
  end

  def test_a_generated_read_escapes_the_path_and_uses_the_default_or_given_mount
    fake = vault
    body = { "data" => { "data" => { "password" => "s3cret" }, "metadata" => { "version" => 3 } } }
    %w[/v1/kv-v2/data/my%20app%2Fdb /v1/my%2Fmount/data/x /v1/kv-v2/data/x].each { |path| fake.json("GET", path, body) }
    secrets = client(fake).secrets

    response = secrets.kv_v2_read("my app/db")
    secrets.kv_v2_read("x", V::VaultRequestOptions.new(mount_path: "/my/mount/"))
    secrets.kv_v2_read("x", V::VaultRequestOptions.new(mount_path: "/"))

    assert_instance_of V::Schema::KvV2ReadResponse, response.data
    assert_equal "s3cret", response.data.data["password"]
    assert_equal 3, response.data.metadata["version"]
    assert_equal %w[/v1/kv-v2/data/my%20app%2Fdb /v1/my%2Fmount/data/x /v1/kv-v2/data/x], fake.received.map(&:path)
    assert(fake.received.all? { |request| request.verb == "GET" })
  end

  def test_a_generated_write_posts_its_model_leaving_out_what_isnt_set
    fake = vault.on("POST", "/v1/secret/data/foo") { [204, {}, ""] }
    request = V::Schema::KvV2WriteRequest.new(
      data: { "password1" => "abc123", "password2" => "correct horse battery staple" }, options: { "cas" => 0 }
    )

    assert_nil client(fake).secrets.kv_v2_write("foo", request, V::VaultRequestOptions.new(mount_path: "secret"))
    assert_equal '{"data":{"password1":"abc123","password2":"correct horse battery staple"},"options":{"cas":0}}',
                 fake.received.first.body
  end

  def test_required_members_are_required_and_sent
    fake = vault.on("POST", "/v1/transit/keys/myapp-kek/set-certificate") { [204, {}, ""] }

    client(fake).secrets.transit_set_certificate_for_key(
      "myapp-kek", V::Schema::TransitSetCertificateForKeyRequest.new(certificate_chain: "pem")
    )

    assert_equal '{"certificate_chain":"pem"}', fake.received.first.body
    assert_raises(ArgumentError) { V::Schema::TransitSetCertificateForKeyRequest.new }
  end

  def test_a_generated_list_adds_list_true_to_the_callers_query
    fake = vault.json("GET", "/v1/kv-v2/metadata/dir/", { "data" => { "keys" => ["a", "b/"] } })

    response = client(fake).secrets.kv_v2_list("dir", V::VaultRequestOptions.new(query_parameters: [%w[after a]]))

    assert_equal ["a", "b/"], response.data.keys
    assert_equal "after=a&list=true", fake.received.first.query
  end

  def test_query_parameters_are_sent_formatted
    fake = vault.json("GET", "/v1/auth/jwt/oidc/callback", { "auth" => { "client_token" => "hvs.from-oidc" } })

    response = client(fake).auth.jwt_oidc_callback("n o", "c", "s")

    assert_equal "client_nonce=n%20o&code=c&state=s", fake.received.first.query
    assert_instance_of V::StaticVaultToken, response.auth.client_token
  end

  def test_a_free_form_body_is_sent_as_it_is
    fake = vault.on("POST", "/v1/cubbyhole/note") { [204, {}, ""] }

    client(fake).secrets.cubbyhole_write("note", { "text" => "hi", "n" => 1 })

    assert_equal '{"text":"hi","n":1}', fake.received.first.body
  end

  def test_a_login_protects_its_token
    fake = vault.json("POST", "/v1/auth/approle/login",
                      { "auth" => { "client_token" => "hvs.login", "policies" => [] } })

    response = client(fake).auth.app_role_login(V::Schema::AppRoleLoginRequest.new(role_id: "r", secret_id: "s"))

    assert_instance_of V::StaticVaultToken, response.auth.client_token
    refute_includes response.auth.client_token.inspect, "hvs.login"
    assert_equal({ "role_id" => "r", "secret_id" => "s" }, JSON.parse(fake.received.first.body))
  end

  def test_system_endpoints
    fake = vault.json("GET", "/v1/sys/leader", { "ha_enabled" => true, "is_self" => true, "leader_address" => "x" })

    response = client(fake).system.leader_status

    assert_instance_of V::Schema::LeaderStatusResponse, response.data
    assert response.data.ha_enabled
  end

  def test_a_generated_method_refuses_missing_arguments_and_paths_that_go_elsewhere
    fake = vault
    secrets = client(fake).secrets

    assert_equal "path is required.", assert_raises(ArgumentError) { secrets.kv_v2_read(nil) }.message
    assert_equal "request is required.", assert_raises(ArgumentError) { secrets.kv_v2_write("p", nil) }.message
    assert_match(/names one path segment/, assert_raises(ArgumentError) do
      secrets.transit_read_key("victim/rotate")
    end.message)
    assert_raises(ArgumentError) { secrets.kv_v2_read("a/../b") }
    assert_empty fake.received
  end

  def test_the_command_takes_settings_given_or_beside_the_spec
    Dir.mktmpdir do |directory|
      spec = File.join(directory, "spec.json")
      given = File.join(directory, "narrow.json")
      File.write(spec, GeneratorTest.spec(GeneratorTest::NARROWING_PATHS, GeneratorTest::NARROWING_SCHEMAS))
      File.write(given, '{"include": ["^BRead$"]}')
      File.write(File.join(directory, G::Command::SETTINGS_FILE_NAME), '{"include": ["^ARead$"]}')
      beside = File.join(directory, "beside")
      given_output = File.join(directory, "given")

      beside_message = run_command("--spec", spec, "--output", beside)
      given_message = run_command("--spec", spec, "--settings", given, "--output", given_output)

      assert_includes beside_message, "with #{File.join(directory, G::Command::SETTINGS_FILE_NAME)}"
      assert_includes beside_message, "6 written, 0 unchanged, 0 stale deleted"
      assert_path_exists File.join(beside, "secrets_api.rb")
      assert_includes given_message, "with #{given}"
      assert_path_exists File.join(given_output, "identity_api.rb")
      refute_path_exists File.join(given_output, "secrets_api.rb")

      File.write(File.join(beside, "schema", "stale.rb"), "")
      File.write(File.join(beside, "secrets_api.rb"), "changed")

      assert_includes run_command("--spec", spec, "--output", beside), "1 written, 5 unchanged, 1 stale deleted"
      refute_path_exists File.join(beside, "schema", "stale.rb")
    end
  end

  def test_the_command_without_settings_generates_everything
    Dir.mktmpdir do |directory|
      spec = File.join(directory, "spec.json")
      File.write(spec, GeneratorTest.spec(GeneratorTest::NARROWING_PATHS, GeneratorTest::NARROWING_SCHEMAS))

      message = run_command("--spec", spec, "--output", directory)

      refute_includes message, " with "
      assert_path_exists File.join(directory, "schema", "unused.rb")
    end
  end

  def test_the_command_refuses_unknown_arguments
    { %w[--bogus x] => "--bogus", %w[--spec] => "--spec", %w[--output out --spec] => "--spec" }.each do |args, bad|
      error = StringIO.new

      assert_equal 2, G::Command.run(args, output: StringIO.new, error: error)
      assert_equal "Unknown argument '#{bad}'. #{G::Command::USAGE}\n", error.string
    end
  end

  def test_the_command_defaults_to_the_gems_own_spec_and_output
    output = StringIO.new

    assert_equal 0, G::Command.run([], output: output, error: StringIO.new)
    assert_includes output.string, "#{File.join(GENERATOR, 'openapi.json')} with "
    assert_includes output.string, "0 written, 81 unchanged, 0 stale deleted, in #{GENERATED}."
  end

  private

  def run_command(*args)
    output = StringIO.new
    error = StringIO.new

    assert_equal 0, G::Command.run(args, output: output, error: error), error.string
    output.string
  end
end
