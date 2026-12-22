# frozen_string_literal: true

require_relative "test_helper"

class OpenSslProviderTest < Minitest::Test
  include CertificateTest

  P = C::OpenSslProvider

  def test_a_pkcs11_uri_is_the_pem_pkcs11_provider_decodes
    pem = P.pkcs11_uri_pem("pkcs11:token=t;object=é")

    assert pem.start_with?("-----BEGIN PKCS#11 PROVIDER URI-----\n")
    assert pem.end_with?("-----END PKCS#11 PROVIDER URI-----\n")
    der = OpenSSL::ASN1.decode(pem.lines[1..-2].join.unpack1("m"))

    assert_equal [OpenSSL::ASN1::ISO64String, OpenSSL::ASN1::UTF8String], der.value.map(&:class)
    assert_equal ["PKCS#11 Provider URI v1.0", "pkcs11:token=t;object=é".b], der.value.map(&:value)
  end

  def test_loading_a_provider_twice_loads_it_once
    P.ensure_loaded("base")
    P.ensure_loaded("base")
    P.ensure_loaded("default")

    assert_equal 1, OpenSSL::Provider.provider_names.count("base")
    assert_includes OpenSSL::Provider.provider_names, "default"
  end

  # Whether OpenSSL lists "default" as loaded depends on its configuration (an openssl.cnf that
  # activates it, as Linux distributions' do); when it does, it isn't loaded again.
  def test_a_default_provider_openssl_already_loaded_isnt_loaded_again
    loaded = P.instance_variable_get(:@loaded)
    saved = loaded.delete("default")
    OpenSSL::Provider.stub(:provider_names, ["default"]) do
      OpenSSL::Provider.stub(:load, ->(*) { flunk "default was loaded again" }) { P.ensure_loaded("default") }
    end

    refute loaded.key?("default")
  ensure
    loaded["default"] = saved if saved
  end

  def test_an_openssl_without_providers_is_refused
    error = P.stub(:supported?, false) { assert_raises(HkdfGuard::PlatformNotSupportedError) { P.ensure_loaded("tpm2") } }

    assert_match(/\AOpenSSL providers need OpenSSL 3 and openssl gem 3.2 or later; this Ruby has /, error.message)
    assert_predicate P, :supported?
  end

  def test_a_missing_well_known_provider_names_its_package
    skip "tpm2-openssl is installed" if tpm2_installed?

    error = assert_raises(HkdfGuard::CryptographicError) { P.ensure_loaded("tpm2") }
    assert_match(/\(for tpm2: the tpm2-openssl package\)\?\z/, error.message)
  end

  def tpm2_installed?
    OpenSSL::Provider.load("tpm2").unload
    true
  rescue OpenSSL::Provider::ProviderError
    false
  end
end
