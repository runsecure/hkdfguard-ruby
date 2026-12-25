# frozen_string_literal: true

require "test_helper"

class VaultJsonTest < Minitest::Test
  V = VaultTest::V
  J = V::VaultJson

  def setup
    @protector, = VaultTest.protector
  end

  def parse(text, redact_lookup: false) = J.parse(text.b, @protector, "The body", redact_lookup: redact_lookup)

  def test_protects_tokens_before_parsing
    body = +'{"auth":{"accessor":"a","client_token":"hvs.lo\u0067in"},' \
            '"wrap_info":{"ttl":60,"token":"hvs.wrap"},"data":null}'
    binary = body.b
    parsed = J.parse(binary, @protector, "x")

    assert parsed.envelope
    assert_equal "\0" * body.bytesize, binary
    token = parsed.value["auth"]["client_token"]

    assert_kind_of V::StaticVaultToken, token
    assert_equal "hvs.login", @protector.decrypt(token.token)
    assert_equal "hvs.wrap", @protector.decrypt(parsed.value["wrap_info"]["token"].token)
    assert_equal "a", parsed.value["auth"]["accessor"]
  end

  def test_a_token_whose_member_was_replaced_is_refused
    # json 3 refuses a repeated member; json 2 keeps the last, which needn't be the object the token
    # came from.
    body = '{"auth":{"client_token":"hvs.x"},"auth":null}'

    assert_raises(HkdfGuard::InvalidDataError) { parse(body) }
    error = JSON.stub(:parse, { "auth" => nil }) { assert_raises(HkdfGuard::InvalidDataError) { parse(body) } }

    assert_equal "The body holds auth more than once.", error.message
  end

  def test_leaves_other_members_alone
    parsed = parse('{"auth":{"client_token":5,"other":{"client_token":"x"}},"wrap_info":"no","x":[1]}')

    assert_equal 5, parsed.value["auth"]["client_token"]
    assert_equal({ "client_token" => "x" }, parsed.value["auth"]["other"])
    assert_equal "no", parsed.value["wrap_info"]
  end

  def test_an_empty_token_is_none
    assert_nil parse('{"auth":{"client_token":""}}').value["auth"]["client_token"]
  end

  def test_refuses_a_token_that_isnt_one
    error = assert_raises(HkdfGuard::InvalidDataError) { parse('{"auth":{"client_token":"has space"}}') }

    assert_equal "Vault returned a token that isn't one: printable ASCII, with no spaces.", error.message
  end

  def test_envelope_detection
    refute parse('{"initialized":true}').envelope
    assert parse('{"x":1,"data":{}}').envelope
    assert parse('{"wrap_info":{}}').envelope
    refute parse("[1,2]").envelope
    assert_equal [1, 2], parse("[1,2]").value
  end

  def test_redacts_a_lookups_token
    body = '{"data":{"accessor":"acc","id":"hvs.secret","nested":{"id":"keep"}},"id":"top"}'
    parsed = parse(body, redact_lookup: true)

    assert_equal "**********", parsed.value["data"]["id"]
    assert_equal "keep", parsed.value["data"]["nested"]["id"]
    assert_equal "top", parsed.value["id"]
    assert_equal "hvs.secret", parse(body).value["data"]["id"]
    held = -> { [@protector.encrypt("hvs.secret"), "not a protected token"] }

    assert_equal "**********", J.parse(body.b, @protector, "x", held_tokens: held).value["data"]["id"]
    assert_equal "other", J.parse('{"data":{"id":"other"}}'.b, @protector, "x", held_tokens: held).value["data"]["id"]
    J.parse('{"data":{"x":1}}'.b, @protector, "x", held_tokens: -> { flunk "asked for with no id" })

    assert_equal 5, parse('{"data":{"id":5}}', redact_lookup: true).value["data"]["id"]
    assert_equal "x", parse('{"data":"x"}', redact_lookup: true).value["data"]
  end

  def test_refuses_what_isnt_json
    ["{", "nope", '{"a":1} x', "\xFF"].each do |text|
      assert_equal "The body isn't valid JSON.", assert_raises(HkdfGuard::InvalidDataError) { parse(text) }.message
    end
  end

  def test_scalars
    assert_equal "5", J.string(5)
    assert_equal "true", J.string(true)
    assert_equal '{"a":[1]}', J.string({ "a" => [1] })
    assert_nil J.string(nil)
    assert_equal 5, J.integer("5")
    assert_equal 5, J.integer(5.9)
    assert_nil J.integer(nil)
    assert_raises(HkdfGuard::InvalidDataError) { J.integer("x") }
    assert_raises(HkdfGuard::InvalidDataError) { J.integer(true) }
    assert_in_delta 1.5, J.number("1.5")
    assert_equal 2, J.number(2)
    assert_nil J.number(nil)
    assert_raises(HkdfGuard::InvalidDataError) { J.number("x") }
    assert_raises(HkdfGuard::InvalidDataError) { J.number([]) }
    assert J.boolean(true)
    assert_nil J.boolean(nil)
    assert_raises(HkdfGuard::InvalidDataError) { J.boolean("true") }
  end

  def test_times
    time = J.time("2026-03-04T05:06:07.123456789Z")

    assert_equal 123_456_789, time.nsec
    assert_equal 2026, time.year
    assert_nil J.time("")
    assert_nil J.time(nil)
    assert_raises(HkdfGuard::InvalidDataError) { J.time(5) }
    assert_equal "'soon' isn't a date-time.", assert_raises(HkdfGuard::InvalidDataError) { J.time("soon") }.message
  end

  class Inner < V::VaultModel
    field :name, :string
  end

  class Outer < V::VaultModel
    field :count, :integer
    field :ratio, :number
    field :when, :time, "created_at"
    field :tags, [:string]
    field :inners, [Inner]
    field :by_name, { value: Inner }
    field :raw, :any
    field :secret, :token
    field :flag, :boolean
  end

  class Derived < Outer
    field :more, :string
  end

  # Refers to Later, defined after it, and to itself: lazily, through a Proc.
  class Earlier < V::VaultModel
    field :later, -> { Later }
    field :children, [-> { Earlier }]
    field :id, :string, required: true
  end

  class Later < V::VaultModel
    field :name, :string
  end

  def test_models
    token = V::StaticVaultToken.new("enc::v1::x")
    json = { "count" => "3", "ratio" => 0.5, "created_at" => "2026-01-01T00:00:00Z", "tags" => [1, "b"],
             "inners" => [{ "name" => "i" }], "by_name" => { "k" => { "name" => "n" } }, "raw" => { "a" => 1 },
             "secret" => token, "flag" => false, "unknown" => 7 }
    model = Outer.from_json(json)

    assert_equal 3, model.count
    assert_equal %w[1 b], model.tags
    assert_equal "i", model.inners.first.name
    assert_equal "n", model.by_name["k"].name
    assert_same token, model.secret
    refute model.flag
    assert_equal({ "unknown" => 7 }, model.extra)
    assert_equal 2026, model.when.year
    hash = model.to_h

    assert_equal "2026-01-01T00:00:00.000000000Z", hash["created_at"]
    assert_equal [{ "name" => "i" }], hash["inners"]
    assert_equal({ "k" => { "name" => "n" } }, hash["by_name"])
    assert_equal 7, hash["unknown"]
    assert_equal "enc::v1::x", JSON.parse(model.to_json)["secret"]
    assert_equal model, Outer.from_json(json)
    assert_equal model.hash, Outer.from_json(json).hash
    refute_equal model, Inner.new(name: "i")
    assert_nil Outer.from_json(nil)
    assert_includes Derived.fields.keys, :count
    refute_includes Outer.fields.keys, :more
  end

  def test_lazy_and_required_fields
    model = Earlier.from_json("later" => { "name" => "l" }, "children" => [{ "later" => nil }])

    assert_equal "l", model.later.name
    assert_nil model.children.first.later
    assert_nil model.id
    assert_equal({ "id" => "e" }, Earlier.new(id: "e").to_h)
    assert_equal "VaultJsonTest::Earlier requires id.", assert_raises(ArgumentError) { Earlier.new }.message
    assert_raises(ArgumentError) { Earlier.new(id: nil) }
  end

  def test_model_construction_and_refusals
    inner = Inner.new(name: "x")

    assert_equal({ "name" => "x" }, inner.to_h)
    assert_empty Inner.new.to_h
    assert_raises(ArgumentError) { Inner.new(nope: 1) }
    assert_raises(HkdfGuard::InvalidDataError) { Inner.from_json([]) }
    assert_raises(HkdfGuard::InvalidDataError) { Outer.from_json("tags" => "x") }
    assert_raises(HkdfGuard::InvalidDataError) { Outer.from_json("by_name" => []) }
    error = assert_raises(HkdfGuard::InvalidDataError) { Outer.from_json("secret" => "hvs.x") }

    assert_equal "A Vault token can only be read by a VaultClient, which protects it.", error.message
  end
end
