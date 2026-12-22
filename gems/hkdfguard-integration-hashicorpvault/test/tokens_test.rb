# frozen_string_literal: true

require "test_helper"

class TokensTest < Minitest::Test
  V = VaultTest::V

  def test_static_token_holds_the_protected_form
    protector, = VaultTest.protector
    token = +"hvs.secret"
    static = V::StaticVaultToken.protect(protector, token)

    assert_equal "\0" * 10, token
    refute_includes static.token, "hvs.secret"
    assert_equal "hvs.secret", protector.decrypt(static.token)
    assert_equal static.token, static.to_s
    assert_equal "#<HkdfGuard::Integration::HashiCorpVault::StaticVaultToken (protected)>", static.inspect
    assert_kind_of V::VaultTokenProvider, static
  end

  def test_static_token_refusals
    protector, = VaultTest.protector

    assert_equal "A Vault token is printable ASCII, with no spaces.",
                 assert_raises(ArgumentError) { V::StaticVaultToken.protect(protector, +"a b") }.message
    assert_raises(ArgumentError) { V::StaticVaultToken.protect(nil, +"a") }
    assert_raises(ArgumentError) { V::StaticVaultToken.new(" ") }
    assert_raises(ArgumentError) { V::StaticVaultToken.new(nil) }
  end

  def test_static_token_source
    token = +"hvs.source"
    source = V::StaticVaultTokenSource.new(token)

    assert_equal "\0" * 10, token
    copy = source.token

    assert_equal "hvs.source", copy.read
    copy.close

    assert_kind_of V::VaultTokenSource, source
    assert_equal "#<HkdfGuard::Integration::HashiCorpVault::StaticVaultTokenSource>", source.inspect
    source.close

    assert_raises(HkdfGuard::ObjectDisposedError) { source.token }
    assert_match(/closed/, source.inspect)
  end

  def test_static_token_source_refusals
    message = "A Vault token is 1-2048 printable ASCII characters, with no spaces."

    assert_equal message, assert_raises(ArgumentError) { V::StaticVaultTokenSource.new(+"") }.message
    assert_equal message, assert_raises(ArgumentError) { V::StaticVaultTokenSource.new("a" * 2049) }.message
    assert_equal message, assert_raises(ArgumentError) { V::StaticVaultTokenSource.new(+"a\n") }.message
  end

  def test_interfaces_must_be_implemented
    assert_raises(NotImplementedError) { Object.new.extend(V::VaultTokenProvider).token }
    assert_raises(NotImplementedError) { Object.new.extend(V::VaultTokenSource).token }
  end
end
