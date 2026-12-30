# frozen_string_literal: true

require "test_helper"
require_relative "../generator/command"

# How the generator handles a spec: what it generates, leaves out and refuses.
class GeneratorTest < Minitest::Test
  G = HkdfGuard::Integration::HashiCorpVault::Generator
  N = G::RubyNames

  def self.spec(paths, schemas, version: "1.0.0")
    %({"openapi": "3.0.2", "info": {"title": "test", "version": #{JSON.generate(version)}},
       "paths": {#{paths}}, "components": {"schemas": {#{schemas}}}})
  end

  def generate(paths, schemas, settings = nil)
    G::VaultClientGenerator.generate(self.class.spec(paths, schemas), settings)
  end

  FULL_PATHS = <<~JSON
    "/a/{a_mount_path}/item/{name}": {
      "parameters": [
        {"name": "name", "in": "path", "required": true, "schema": {"type": "string"}, "description": "The item's <name>."},
        {"name": "a_mount_path", "in": "path", "required": true, "schema": {"type": "string", "default": "a"}}
      ],
      "x-vault-sudo": true,
      "get": {"operationId": "a-read", "tags": ["secrets"], "summary": "Reads & returns.",
              "parameters": [{"name": "list", "in": "query", "required": true, "schema": {"type": "string", "enum": ["true"]}},
                             {"name": "version", "in": "query", "schema": {"type": "integer"}},
                             {"name": "options", "in": "query", "schema": {"type": "boolean", "default": false}},
                             {"name": "class", "in": "query", "schema": {"type": "integer", "format": "int64"}}],
              "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AReadResponse"}}}}}},
      "post": {"operationId": "a-write", "tags": ["secrets"], "deprecated": true,
               "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A_writeRequest"}}}},
               "responses": {"204": {"description": "No Content"}}},
      "delete": {"operationId": "a-delete2", "tags": ["secrets"], "responses": {"204": {"description": "No Content"}}}
    },
    "/sys/stub": {"get": {"operationId": "enterprise-stub-read", "tags": ["system"], "responses": {}}},
    "/sys/thing": {"post": {"operationId": "thing", "tags": ["custom"], "x-vault-unauthenticated": true, "description": "Does a thing.",
                   "requestBody": {"content": {"application/json": {"schema": {"type": "object", "additionalProperties": true}}}},
                   "responses": {"200": {"description": "OK"}}}}
  JSON

  FULL_SCHEMAS = <<~JSON
    "AReadResponse": {"type": "object", "properties": {
      "a_read_response": {"type": "string"},
      "ttl": {"type": "string", "format": "duration", "default": "1h", "enum": ["1h", "2h"]},
      "when": {"type": "string", "format": "date-time"},
      "count": {"type": "integer", "format": "int64"}, "rate": {"type": "number"}, "ok": {"type": "boolean"},
      "list": {"type": "array"}, "ints": {"type": "array", "items": {"type": "integer"}},
      "map": {"type": "object"}, "typed_map": {"type": "object", "additionalProperties": {"type": "string"}},
      "any": {}, "old": {"type": "string", "deprecated": true}, "Ok": {"type": "boolean"}, "hash": {"type": "string"},
      "lastWAL": {"type": "integer"}}},
    "A_writeRequest": {"type": "object", "required": ["name"], "properties": {
      "name": {"type": "string"}, "map": {"type": "object"}, "list": {"type": "array"}, "any": {},
      "ref": {"$ref": "#/components/schemas/AReadResponse"}}},
    "ADelete2Response": {"type": "object"},
    "EnterpriseStubReadResponse": {"type": "object"},
    "Unused": {"type": "object", "description": "Not used."},
    "UnusedRequest": {"type": "object"}
  JSON

  def full = @full ||= generate(FULL_PATHS, FULL_SCHEMAS)

  def test_leaves_out_duplicates_and_enterprise_stubs_and_their_schemas
    assert_equal %w[custom_api.rb schema/a_read_response.rb schema/a_write_request.rb schema/unused.rb
                    schema/unused_request.rb secrets_api.rb vault_client_apis.rb], full.keys
    refute_includes full["secrets_api.rb"], "a_delete2"
    full.each_value do |code|
      assert code.start_with?("# frozen_string_literal: true\n")
      RubyVM::InstructionSequence.compile(code)
    end
  end

  def test_an_operations_method
    secrets = full["secrets_api.rb"]

    assert_includes secrets, "def a_read(name, version, options_parameter, class_parameter, options = nil)"
    assert_includes secrets, 'request_path = "/v1/a/" + VaultClient.escape_path_segment(VaultClient.mount_path_or(' \
                             'options, "a"), "options.mount_path") + "/item/" + ' \
                             'VaultClient.escape_name_segment(name, "name")'
    assert_includes secrets, "query << %w[list true]"
    assert_includes secrets, 'query << ["options", VaultClient.format_query_value(options_parameter)]'
    assert_includes secrets, "@client.perform(\"GET\", request_path, nil, query, options, Schema::AReadResponse)"
    assert_includes secrets, "# Reads & returns."
    assert_includes secrets,
                    "# GET /v1/a/{a_mount_path}/item/{name} with list=true. Needs a token with sudo capability."
    assert_includes secrets, "# name: The item's <name>."
    assert_includes secrets, "# options_parameter: The options query parameter. Vault's default: false."
    assert_includes secrets, "its mount_path is where the secrets engine is mounted, \"a\" by default."
    assert_includes secrets, "# Deprecated by Vault.\n        def a_write(name, request, options = nil)"
    assert_includes secrets, "# request: The request body, a Schema::AWriteRequest."
  end

  # A secrets engine's mount path comes straight after /v1/, where Vault's own APIs are too.
  def test_a_mount_path_straight_under_v1_is_guarded
    parameter = lambda { |name|
      %({"name": "#{name}", "in": "path", "required": true, "schema": {"type": "string", "default": "m"}})
    }
    paths = %w[/{m_mount_path}/{path} /{m_mount_path}/data/{path}
               /auth/{m_mount_path}/{path}].each_with_index.map do |path, i|
      %("#{path}": {"parameters": [#{parameter.call('m_mount_path')}, #{parameter.call('path')}],
                   "get": {"operationId": "read-#{i.zero? ? 'a' : %w[a b c][i]}", "tags": ["secrets"]}})
    end
    code = generate(paths.join(","), "")["secrets_api.rb"]
    guarded = 'VaultClient.escape_path_segment(VaultClient.secrets_mount_path_or(options, "m"), "options.mount_path")'
    unguarded = guarded.sub("secrets_mount_path_or", "mount_path_or")

    assert_includes code, %("/v1/" + #{guarded} + "/" + VaultClient.escape_secret_path(path, options, "path")\n)
    assert_includes code, %("/v1/" + #{guarded} + "/data/" + VaultClient.escape_path_segment(path, "path")\n)
    assert_includes code, %("/v1/auth/" + #{unguarded} + "/" + VaultClient.escape_path_segment(path, "path")\n)
  end

  def test_a_class_of_its_own_for_an_unknown_tag
    custom = full["custom_api.rb"]

    assert_includes custom, "def thing(request, options = nil)"
    assert_includes custom, "# request: The request body, a Hash."
    assert_includes custom, "# Does a thing."
    assert_includes custom, "Needs no token."
    assert_includes custom, "Vault's \"custom\" endpoints. Reached through VaultClient#custom."
    assert_includes full["vault_client_apis.rb"], "def custom = CustomApi.new(self)"
  end

  def test_a_returned_model
    response = full["schema/a_read_response.rb"]

    assert_includes response, "class AReadResponse < VaultModel"
    assert_includes response, "field :a_read_response, :string\n"
    assert_includes response, '# A duration: seconds, or a Go duration such as "24h". One of: "1h", "2h". ' \
                              "Vault's default: \"1h\"."
    assert_includes response, "field :when, :time\n"
    assert_includes response, "field :count, :integer\n"
    assert_includes response, "field :rate, :number\n"
    assert_includes response, "field :list, [:any]\n"
    assert_includes response, "field :ints, [:integer]\n"
    assert_includes response, "field :map, { value: :any }\n"
    assert_includes response, "field :typed_map, { value: :string }\n"
    assert_includes response, "field :any, :any\n"
    assert_includes response, "# Deprecated by Vault.\n          field :old, :string\n"
    assert_includes response, "field :ok_2, :boolean, \"Ok\"\n"
    assert_includes response, "field :hash_value, :string, \"hash\"\n"
    assert_includes response, "field :last_wal, :integer, \"lastWAL\"\n"
    assert_includes response, "# The data SecretsApi#a_read returns."
    refute_includes response, "required"
  end

  def test_a_sent_model_and_unused_ones
    request = full["schema/a_write_request.rb"]

    assert_includes request, "class AWriteRequest < VaultModel"
    assert_includes request, "field :name, :string, required: true\n"
    assert_includes request, "field :map, { value: :any }\n"
    assert_includes request, "field :ref, -> { AReadResponse }\n"
    assert_includes request, "# The request body of SecretsApi#a_write."
    assert_includes full["schema/unused.rb"], "# Not used."
    assert_includes full["schema/unused_request.rb"], "# The UnusedRequest schema."
    assert_includes full["schema/unused_request.rb"], "class UnusedRequest < VaultModel\n        end"
  end

  def test_adjacent_placeholders
    paths = '"/x/{a}{b}": {"get": {"operationId": "x", "tags": ["system"], "parameters": [' \
            '{"name": "a", "in": "path", "schema": {"type": "string"}}, ' \
            '{"name": "b", "in": "path", "schema": {"type": "string"}}]}}'

    assert_includes generate(paths, "")["system_api.rb"],
                    'request_path = "/v1/x/" + VaultClient.escape_name_segment(a, "a") + ' \
                    'VaultClient.escape_name_segment(b, "b")'
  end

  def test_a_model_returned_by_several_operations_names_them_all
    paths = <<~JSON
      "/a": {"get": {"operationId": "a", "tags": ["system"], "responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/R"}}}}}},
             "put": {"operationId": "b", "tags": ["system"], "responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/R"}}}}}}}
    JSON
    files = generate(paths, %("R": {"type": "object", "properties": {"r": {"$ref": "#/components/schemas/R"}}}))

    assert_includes files["schema/r.rb"], "# The data SystemApi#a, SystemApi#b return."
    assert_includes files["schema/r.rb"], "field :r, -> { R }"
  end

  REFUSALS = [
    ['"/x": {"get": {"tags": ["system"], "responses": {}}}', "", "no operationId"],
    ['"/x": {"get": {"operationId": "x", "responses": {}}}', "", "has 0 tags"],
    ['"/x": {"get": {"operationId": "x", "tags": ["a", "b"], "responses": {}}}', "", "has 2 tags"],
    ['"/x": {"get": {"operationId": "x", "tags": ["system"], "parameters": [{"name": "h", "in": "header", ' \
     '"schema": {"type": "string"}}], "responses": {}}}', "", "header parameter"],
    ['"/x": {"get": {"operationId": "x", "tags": ["system"], "parameters": [{"name": "q", "in": "query", ' \
     '"schema": {"type": "array"}}], "responses": {}}}', "", "only string, integer and boolean"],
    ['"/x": {"get": {"operationId": "x", "tags": ["system"], "parameters": [{"name": "q", "in": "query"}], ' \
     '"responses": {}}}', "", "is a typeless"],
    ['"/x/{y}": {"get": {"operationId": "x", "tags": ["system"], "responses": {}}}', "",
     "placeholder {y} with no parameter"],
    ['"/x/{q}": {"get": {"operationId": "x", "tags": ["system"], "parameters": [{"name": "q", "in": "query", ' \
     '"schema": {"type": "string"}}], "responses": {}}}', "", "placeholder {q} with no parameter"],
    ['"/{m_mount_path}": {"get": {"operationId": "x", "tags": ["secrets"], "parameters": [{"name": "m_mount_path", ' \
     '"in": "path", "schema": {"type": "string"}}], "responses": {}}}', "", "has no default"],
    ['"/x": {"post": {"operationId": "x", "tags": ["system"], "requestBody": {"content": {"text/plain": ' \
     '{"schema": {"type": "string"}}}}, "responses": {}}}', "", "isn't only application/json"],
    ['"/x": {"post": {"operationId": "x", "tags": ["system"], "requestBody": {"content": {"application/json": ' \
     '{"schema": {"type": "string"}}}}, "responses": {}}}', "", "neither a $ref nor a free-form object"],
    ['"/x": {"post": {"operationId": "x", "tags": ["system"], "requestBody": {"content": {"application/json": ' \
     '{"schema": {"$ref": "#/definitions/X"}}}}, "responses": {}}}', "", "Unsupported $ref"],
    ['"/x": {"post": {"operationId": "x", "tags": ["system"], "requestBody": {"content": {"application/json": ' \
     '{"schema": {"$ref": "#/components/schemas/Missing"}}}}, "responses": {}}}', "", "missing or excluded"],
    ["", '"S": {"type": "string"}', "isn't an object"],
    ["", '"S": {"type": "object", "properties": {"p": {"type": "object", "properties": {}}}}', "properties of its own"],
    ["", '"S": {"type": "object", "properties": {"p": {"type": "tuple"}}}', "type 'tuple'"],
    ["", '"A_b": {"type": "object"}, "AB": {"type": "object"}', "would all be named AB"],
    ["", '"ABTest": {"type": "object"}, "AbTest": {"type": "object"}', "would all be in schema/ab_test.rb"]
  ].freeze

  def test_refuses_what_it_doesnt_handle
    REFUSALS.each do |paths, schemas, message|
      error = assert_raises(G::Error, message) { generate(paths, schemas) }

      assert_includes error.message, message
    end
  end

  def test_an_operation_overrides_a_path_parameter_and_its_first_2xx_response_is_typed
    paths = <<~JSON
      "/x/{name}": {
        "x-vault-unauthenticated": true,
        "parameters": [{"name": "name", "in": "path", "description": "Shared.", "schema": {"type": "string"}}],
        "get": {"operationId": "x-read", "tags": ["system"],
                "parameters": [{"name": "name", "in": "path", "description": "Overridden.", "schema": {"type": "string"}}],
                "responses": {"400": {"description": "Bad"},
                              "200": {"description": "OK", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/XResponse"}}}}}},
        "delete": {"operationId": "x-delete", "tags": ["system"], "x-vault-sudo": true}
      }
    JSON
    files = G::VaultClientGenerator.generate(self.class.spec(paths, '"XResponse": {"type": "object"}', version: nil))
    api = files["system_api.rb"]

    assert_includes api, "HashiCorp Vault API )."
    ["1.0\nputs 1", "1 0", "1.0#x"].each do |version|
      assert_raises(G::Error, version.inspect) do
        G::VaultClientGenerator.generate(self.class.spec(paths, '"XResponse": {"type": "object"}', version: version))
      end
    end
    assert_includes api, "# name: Overridden."
    # The read takes its own; only the delete, which doesn't override it, takes the path's.
    assert_equal 1, api.scan("# name: Shared.").size
    assert_includes api, "@client.perform(\"GET\", request_path, nil, query, options, Schema::XResponse)"
    assert_includes api, "@client.perform(\"DELETE\", request_path, nil, query, options, nil)"
    assert_equal 2, api.scan("Needs no token.").size
    assert_equal 1, api.scan("Needs a token with sudo capability.").size
    assert_includes api, "# GET /v1/x/{name}."
    assert_includes api, "# DELETE /v1/x/{name}.\n"
  end

  def test_summaries_fall_back_to_the_description_then_the_paths_then_the_method
    paths = <<~JSON
      "/a": {"get": {"operationId": "a", "tags": ["system"], "description": "Described.", "responses": {}}},
      "/b": {"description": "The path's.", "get": {"operationId": "b", "tags": ["system"], "responses": {}}},
      "/c": {"get": {"operationId": "c", "tags": ["system"], "summary": "Sum.", "description": "Desc  ribed\\n here."}},
      "/d": {"get": {"operationId": "d", "tags": ["system"]}}
    JSON
    api = generate(paths, "")["system_api.rb"]

    assert_includes api, "# Described.\n        #\n        # GET /v1/a.\n"
    assert_includes api, "# The path's.\n        #\n        # GET /v1/b.\n"
    assert_includes api, "# Sum.\n        #\n        # GET /v1/c. Desc ribed here.\n"
    assert_includes api, "# GET /v1/d.\n        #\n        # GET /v1/d.\n"
    assert_includes api, "def d(options = nil)\n          request_path = \"/v1/d\"\n"
  end

  NARROWING_PATHS = <<~JSON
    "/a": {
      "get": {"operationId": "a-read", "tags": ["secrets"],
              "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AReadResponse"}}}}}},
      "post": {"operationId": "a-write", "tags": ["secrets"],
               "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/AWriteRequest"}}}},
               "responses": {"204": {"description": "No Content"}}}
    },
    "/b": {"get": {"operationId": "b-read", "tags": ["identity"],
                   "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/BReadResponse"}}}}}}}
  JSON

  NARROWING_SCHEMAS = <<~JSON
    "AReadResponse": {"type": "object", "properties": {"item": {"$ref": "#/components/schemas/Item"},
                                                        "items": {"type": "array", "items": {"$ref": "#/components/schemas/Other"}}}},
    "Item": {"type": "object", "properties": {"inner": {"$ref": "#/components/schemas/Inner"}}},
    "Inner": {"type": "object", "properties": {"back": {"$ref": "#/components/schemas/Item"}}},
    "Other": {"type": "object"},
    "AWriteRequest": {"type": "object"},
    "BReadResponse": {"type": "object"},
    "Unused": {"type": "object"}
  JSON

  def test_an_include_list_keeps_only_its_operations_the_schemas_they_use_and_their_classes
    files = generate(NARROWING_PATHS, NARROWING_SCHEMAS, '{"description": "test", "include": ["^ARead$"]}')

    assert_equal %w[schema/a_read_response.rb schema/inner.rb schema/item.rb schema/other.rb secrets_api.rb
                    vault_client_apis.rb], files.keys
    assert_includes files["secrets_api.rb"], "def a_read("
    refute_includes files["secrets_api.rb"], "def a_write("
    refute_includes files["vault_client_apis.rb"], "identity"
  end

  def test_without_settings_or_an_include_list_everything_is_generated
    all = generate(NARROWING_PATHS, NARROWING_SCHEMAS)

    assert_equal all.keys, generate(NARROWING_PATHS, NARROWING_SCHEMAS, '{"description": "nothing narrowed"}').keys
    assert_includes all.keys, "schema/unused.rb"
    assert_includes all.keys, "identity_api.rb"
    # In vault-client-go's order of tags.
    assert_operator all["vault_client_apis.rb"].index("def identity"), :<,
                    all["vault_client_apis.rb"].index("def secrets")
  end

  BAD_SETTINGS = [
    ['{"include": ["^ARead$", "^Missing$"]}', "'^Missing$' matches no operation"],
    ['{"include": []}', "non-empty array"],
    ['{"include": "^ARead$"}', "non-empty array"],
    ['{"include": [1]}', "non-empty array"],
    ['{"include": ["("]}', "isn't a regular expression"],
    ['{"exclude": ["x"]}', "Unknown generator setting 'exclude'"],
    ['["^ARead$"]', "must be a JSON object"],
    ["not json", "aren't JSON"]
  ].freeze

  def test_bad_settings_are_refused
    BAD_SETTINGS.each do |settings, message|
      error = assert_raises(G::Error, settings) { generate(NARROWING_PATHS, NARROWING_SCHEMAS, settings) }

      assert_includes error.message, message
    end
  end

  def test_an_included_operations_missing_schema_is_refused
    schemas = NARROWING_SCHEMAS.sub(/^"Inner".*\n/, "")
    error = assert_raises(G::Error) { generate(NARROWING_PATHS, schemas, '{"include": ["^ARead$"]}') }

    assert_includes error.message, "Schema Inner is referred to but missing"
  end

  def test_names
    assert_equal(%w[KvV2Read HcpLinkResourceID _2fa Value], %w[kv-v2-read hcp_link_resource_ID 2fa --].map do |n|
      N.pascal(n)
    end)
    assert_equal "N2fa", N.constant("2fa")
    assert_equal "AWriteRequest", N.constant("A_writeRequest")
    assert_equal(%w[kv_v2_read hcp_link_resource_id a_read_response last_wal _2fa value],
                 %w[kv-v2-read hcp_link_resource_ID AReadResponse lastWAL 2fa --].map { |n| N.snake(n) })
    assert_equal "role_name", N.variable("role_name")
    assert_equal "class_parameter", N.variable("class")
    assert_equal "options_parameter", N.variable("options", ["options"])
    assert_equal "x_parameter_parameter", N.variable("x", %w[x x_parameter])
    assert_equal '"a\\\\b\\"c\\n\\#{x}"', N.literal("a\\b\"c\n\#{x}")
    assert_equal "a b c", N.comment(" a\n b\t\tc ")
  end
end
