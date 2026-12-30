# frozen_string_literal: true

require_relative "test_helper"

class CertificateOptionsTest < Minitest::Test
  include CertificateTest

  def test_the_defaults_are_the_safe_ones
    options = C::CertificateOptions.new

    assert options.require_private_key
    assert_nil options.thumbprint
    assert_equal %w[LocalMachine My], [C::CertificateStoreOptions.new.store_location, C::CertificateStoreOptions.new.store_name]
    assert_equal "tpm2", C::LinuxOpenSslProviderOptions.new.provider
    file = C::CertificateFileOptions.new

    assert_equal "Pkcs12", file.format
    refute file.allow_unprotected_private_key
  end

  def test_the_documented_shapes_bind_from_configuration
    options = C::CertificateOptions.from_h(
      "Windows" => { "StoreLocation" => "CurrentUser", "StoreName" => "Root", "Subject" => "CN=api" },
      "macos" => { store_location: 2, store_name: "6", subject: "CN=mac" },
      "Linux" => { "Provider" => "pkcs11", "KeyUri" => "pkcs11:object=k", "CertificateFile" => "/etc/c.pem" },
      :File => { "Path" => "/etc/c.pem", "Format" => "pem", "KeyPath" => "/etc/k.pem", "PasswordSecretName" => "pw",
                 "AllowUnprotectedPrivateKey" => "True" },
      "RequirePrivateKey" => "false", "Thumbprint" => "AB", "Unknown" => 1
    )

    assert_equal C::CertificateStoreOptions.new(store_location: "CurrentUser", store_name: "Root", subject: "CN=api"),
                 options.windows
    assert_equal C::CertificateStoreOptions.new(store_location: "LocalMachine", store_name: "Root", subject: "CN=mac"),
                 options.macos
    assert_equal({ provider: "pkcs11", key_uri: "pkcs11:object=k", certificate_file: "/etc/c.pem" }, options.linux.to_h)
    assert_equal C::CertificateFileOptions.new(path: "/etc/c.pem", format: "Pem", key_path: "/etc/k.pem",
                                               password_secret_name: "pw", allow_unprotected_private_key: true),
                 options.file
    refute options.require_private_key
    assert_equal "AB", options.thumbprint
  end

  def test_unset_values_keep_their_defaults_and_sections_stay_unset
    options = C::CertificateOptions.from_h("RequirePrivateKey" => "", "Windows" => nil, "Thumbprint" => nil,
                                           "File" => { "AllowUnprotectedPrivateKey" => nil })

    assert options.require_private_key
    assert_nil options.windows
    refute options.file.allow_unprotected_private_key
    assert C::CertificateOptions.from_h("RequirePrivateKey" => nil).require_private_key
    assert C::CertificateOptions.from_h("RequirePrivateKey" => true).require_private_key
  end

  def test_enumerations_read_names_ignoring_case_and_underscores_or_numbers
    assert_equal "CurrentUser", C::StoreLocation.from(:current_user)
    assert_equal "TrustedPeople", C::StoreName.from(" trustedpeople ")
    assert_equal "Pkcs12", C::CertificateFileFormat.from(0)
    assert_equal "Pem", C::CertificateFileFormat.from("+1")
  end

  def test_an_enumeration_keeps_what_names_none_for_the_validator_to_report
    assert_equal 9, C::StoreName.from(9)
    assert_equal "9", C::StoreName.from("9")
    assert_equal "Pfx", C::CertificateFileFormat.from("Pfx")
    assert_in_delta 1.5, C::CertificateFileFormat.from(1.5)
    assert_nil C::StoreLocation.from(nil)
  end

  def test_values_that_cant_be_what_their_key_needs_are_refused
    error = assert_raises(ArgumentError) { C::CertificateOptions.from_h("RequirePrivateKey" => "yes") }
    assert_equal 'CertificateOptions.RequirePrivateKey must be true or false: "yes".', error.message

    error = assert_raises(ArgumentError) { C::CertificateOptions.from_h("File" => "/etc/c.pem") }
    assert_equal "CertificateOptions.File must be a Hash.", error.message
    assert_raises(ArgumentError) { C::CertificateOptions.from_h(nil) }
  end

  def test_unknown_keywords_are_refused
    error = assert_raises(ArgumentError) { C::CertificateFileOptions.new(password: "x") }
    assert_equal "Unknown CertificateFileOptions option: password.", error.message
  end

  def test_sections_compare_by_value
    one = C::LinuxOpenSslProviderOptions.new(key_uri: "/k")

    assert_equal one, C::LinuxOpenSslProviderOptions.new(key_uri: "/k")
    assert one.eql?(C::LinuxOpenSslProviderOptions.new(key_uri: "/k"))
    assert_equal one.hash, C::LinuxOpenSslProviderOptions.new(key_uri: "/k").hash
    refute_equal one, C::LinuxOpenSslProviderOptions.new(key_uri: "/j")
    refute_equal one, one.to_h
  end

  def test_the_platform_is_the_first_operating_system_that_holds
    assert_equal :windows, C.platform("mingw32")
    assert_equal :macos, C.platform("darwin24")
    assert_equal :linux, C.platform("linux-gnu")
    assert_equal :other, C.platform("freebsd14")
    assert_includes %i[windows macos linux other], C.platform
  end
end
