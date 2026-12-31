# frozen_string_literal: true

require_relative "test_helper"

class CertificateOptionsValidatorTest < Minitest::Test
  include CertificateTest

  SHA1 = "ab" * 20

  def validator(platform = :linux) = C::CertificateOptionsValidator.new(platform: platform)

  def store(**) = C::CertificateStoreOptions.new(subject: "CN=api.example.com", **)

  def linux(**)
    C::LinuxOpenSslProviderOptions.new(key_uri: "/etc/svc/key.pem", certificate_file: "/etc/svc/c.pem", **)
  end

  def file(**) = C::CertificateFileOptions.new(path: "/etc/svc/c.p12", password_secret_name: "pw", **)

  def problems(platform = :linux, **) = validator(platform).validate(C::CertificateOptions.new(**))

  def test_each_source_is_valid_on_its_own_platform
    assert_empty problems(:windows, windows: store)
    assert_empty problems(:macos, macos: store)
    assert_empty problems(:linux, linux: linux)
    %i[macos linux other].each { |platform| assert_empty problems(platform, file: file) }
    assert_empty problems(:windows, file: file(path: "C:/certs/c.p12"))
  end

  def test_a_native_source_is_refused_on_another_platform
    assert_equal ["The Windows certificate source can only be used on Windows; this is Linux."],
                 problems(:linux, windows: store)
    assert_equal ["The MacOS certificate source can only be used on MacOS; this is Windows."],
                 problems(:windows, macos: store)
    assert_equal ["The Linux certificate source can only be used on Linux; this is macOS."],
                 problems(:macos, linux: linux)
  end

  def test_an_unknown_platform_is_named_as_it_is
    assert_equal ["The Linux certificate source can only be used on Linux; this is other."],
                 problems(:other, linux: linux)
  end

  def test_no_source_or_more_than_one_is_refused
    assert_equal ["One certificate source is required: Windows, MacOS, Linux or File."], problems
    assert_includes problems(:linux, linux: linux, file: file),
                    "Only one certificate source can be set, but Linux, File are."
  end

  def test_a_store_takes_a_subject_distinguished_name
    ["CN=api.example.com", "CN=api.example.com, O=Contoso, C=US", 'CN="a, b"', "OID.2.5.4.3=x"].each do |subject|
      assert_empty problems(:windows, windows: store(subject: subject)), subject
    end
  end

  def test_a_thumbprint_pins_a_store_without_a_subject
    [SHA1, "#{'AB:' * 31}AB", "\u200E#{SHA1}"].each do |thumbprint|
      assert_empty problems(:windows, windows: store(subject: nil), thumbprint: thumbprint), thumbprint
    end
  end

  def test_a_thumbprint_that_isnt_one_is_refused
    ["", "abc", "zz" * 20, "a" * 300].each do |thumbprint|
      assert_equal ["Thumbprint must be a certificate's SHA-1 (40 hex digits) or SHA-256 (64 hex digits) thumbprint, " \
                    "not '#{thumbprint}'."], problems(:linux, file: file, thumbprint: thumbprint)
    end
  end

  def test_a_store_needs_a_subject_that_is_a_distinguished_name
    required = "Windows.Subject is required unless Thumbprint is set: the certificate's subject distinguished name, " \
               "e.g. \"CN=api.example.com\"."

    [nil, "", "  "].each { |subject| assert_equal [required], problems(:windows, windows: store(subject: subject)) }
    assert_equal [required], problems(:windows, windows: store(subject: " "), thumbprint: SHA1)
    assert_equal ["Windows.Subject must be a distinguished name, e.g. \"CN=api.example.com, O=Contoso\", not " \
                  "'api.example.com'."], problems(:windows, windows: store(subject: "api.example.com"))
  end

  def test_a_store_needs_a_store_location_and_name_that_are_ones
    assert_equal ["MacOS.StoreLocation must be CurrentUser or LocalMachine, not 3.",
                  "MacOS.StoreName must be a store's name - My, Root, CertificateAuthority, TrustedPeople... - not " \
                  "Personal."],
                 problems(:macos, macos: store(store_location: 3, store_name: "Personal"))
  end

  def test_a_linux_provider_may_hold_hyphens_and_underscores
    %w[tpm2 pkcs11 my-provider my_provider].each do |provider|
      assert_empty problems(linux: linux(provider: provider, key_uri: "pkcs11:object=k")), provider
    end
  end

  # They would read a key in the clear from any file, around File.AllowUnprotectedPrivateKey.
  def test_openssls_own_providers_are_refused
    %w[default base legacy fips null Default].each do |provider|
      problem = problems(linux: linux(provider: provider, key_uri: "pkcs11:object=k"))

      assert_equal 1, problem.length
      assert_match(/\ALinux.Provider '#{provider}' is one of OpenSSL's own, /, problem.first)
    end
  end

  def test_a_linux_key_file_is_only_for_the_tpm2_provider
    ["/etc/key.pem", "file:/etc/key.pem"].each do |uri|
      assert_empty problems(linux: linux(provider: "tpm2", key_uri: uri))
      assert_equal ["Linux.KeyUri may be a file path only with the tpm2 provider, for a TPM key blob; other " \
                    "providers name the key with a URI (\"pkcs11:...\")."],
                   problems(linux: linux(provider: "pkcs11", key_uri: uri))
    end
  end

  def test_a_linux_provider_must_be_a_providers_name
    [nil, "", "tpm2 ", "../tpm2", "tpm2;x", "é"].each do |provider|
      assert_equal ["Linux.Provider must be an OpenSSL provider's name - \"tpm2\" or \"pkcs11\" - not '#{provider}'."],
                   problems(linux: linux(provider: provider, key_uri: "pkcs11:object=k")), provider.inspect
    end
  end

  def test_a_linux_key_is_required_only_with_a_private_key
    message = "Linux.KeyUri is required: the key as the provider names it, e.g. \"pkcs11:token=...;object=...\" or " \
              "the path of a TSS2 PRIVATE KEY file."

    assert_equal [message], problems(linux: linux(key_uri: " "))
    assert_empty problems(linux: linux(key_uri: nil), require_private_key: false)
  end

  def test_a_linux_key_must_be_one_a_decoder_reads
    ["/k.pem", "file:/k.pem", "pkcs11:token=t;object=k", "pkcs11:object=k?pin-source=file:/etc/pin"].each do |uri|
      assert_empty problems(linux: linux(key_uri: uri)), uri
    end
    assert_match(/is a persistent TPM handle/, problems(linux: linux(key_uri: "handle:0x81000001")).first)
    assert_equal ["Linux.KeyUri must be a \"pkcs11:\" URI or the absolute path of a key file the provider decodes (a " \
                  "TSS2 PRIVATE KEY PEM, for tpm2), not 'k.pem'."], problems(linux: linux(key_uri: "k.pem"))
    pin = problems(linux: linux(key_uri: "pkcs11:object=k?module-name=x& PIN-Value =1234"))

    assert_match(/holds the token's PIN/, pin.first)
    refute_includes pin.first, "1234"
  end

  def test_a_pin_anywhere_in_a_pkcs11_uri_is_refused
    ["pkcs11:object=k;pin-value=1234", "pkcs11:object=k?pin-source=x?pin-value=1234",
     "pkcs11:object=k?%70in-value=1234", "pkcs11:object=k;PIN%2DVALUE=1234", "pkcs11:pin-value=1234"].each do |uri|
      assert_match(/holds the token's PIN/, problems(linux: linux(key_uri: uri)).first, uri)
    end
    assert_empty problems(linux: linux(key_uri: "pkcs11:object=pin-value?pin-source=file:/etc/pin-value"))
  end

  # Second-review nit: another case of the scheme, or a leading space, no longer reaches the message
  # that quotes the URI, PIN and all.
  def test_a_pkcs11_uri_spelled_otherwise_is_checked_and_never_quoted
    ["PKCS11:object=k;pin-value=1234", " pkcs11:object=k?pin-value=1234", "Pkcs11:pin-value=1234"].each do |uri|
      problem = problems(linux: linux(key_uri: uri)).first

      assert_match(/holds the token's PIN/, problem, uri)
      refute_includes problem, "1234"
    end
    ["PKCS11:object=k", " pkcs11:object=k"].each do |uri|
      assert_equal ["Linux.KeyUri must begin \"pkcs11:\", in lower case with nothing before it, to be read as a " \
                    "PKCS#11 URI."], problems(linux: linux(key_uri: uri)), uri
    end
  end

  def test_a_file_path_must_be_absolute
    { nil => "is required.", " " => "is required.", "c.p12" => "must be an absolute path, not 'c.p12'.",
      "./c.p12" => "must be an absolute path, not './c.p12'." }.each do |path, reason|
      assert_equal ["File.Path #{reason}"], problems(file: file(path: path)), path.inspect
    end
    assert_equal ["Linux.CertificateFile is required."], problems(linux: linux(certificate_file: nil))
  end

  def test_a_windows_path_is_absolute_with_its_drive_or_a_share
    assert C::CertificateOptionsValidator.absolute?("C:\\certs\\c.p12", :windows)
    assert C::CertificateOptionsValidator.absolute?("c:/certs/c.p12", :windows)
    assert C::CertificateOptionsValidator.absolute?("\\\\server\\share\\c.p12", :windows)
    refute C::CertificateOptionsValidator.absolute?("\\certs\\c.p12", :windows)
    refute C::CertificateOptionsValidator.absolute?("C:c.p12", :windows)
    refute C::CertificateOptionsValidator.absolute?("C:\\c.p12", :linux)
    assert_empty problems(:windows, file: file(path: "D:\\certs\\c.p12"))
  end

  def test_a_pem_file_needs_a_key_path_only_with_a_private_key
    assert_equal ["File.KeyPath is required."], problems(file: file(format: "Pem"))
    assert_empty problems(file: file(format: "Pem", key_path: "/etc/svc/k.pem"))
    assert_empty problems(file: file(format: "Pem", password_secret_name: nil), require_private_key: false)
  end

  def test_a_file_format_must_be_one
    assert_equal ["File.Format must be Pkcs12 or Pem, not Pfx."], problems(file: file(format: "Pfx"))
  end

  def test_a_key_file_needs_a_password_unless_an_unprotected_key_is_allowed
    message = "File.PasswordSecretName is required: a private key file must be protected by a password, read from a " \
              "protected secret. Set File.AllowUnprotectedPrivateKey to accept a plaintext key, for development only."

    assert_equal [message], problems(file: file(password_secret_name: nil))
    assert_empty problems(file: file(password_secret_name: nil, allow_unprotected_private_key: true))
    assert_empty problems(file: file(password_secret_name: nil), require_private_key: false)
  end

  def test_an_empty_password_secret_name_is_refused
    assert_equal ["File.PasswordSecretName can't be empty: name the secret holding the key's password, or leave it " \
                  "unset."], problems(file: file(password_secret_name: " "))
  end

  def test_the_validator_checks_for_the_running_platform_and_refuses_what_isnt_options
    assert_equal C.platform, C::CertificateOptionsValidator.new.platform
    assert_raises(ArgumentError) { validator.validate({}) }
  end

  def test_validate_bang_returns_valid_options_and_raises_every_failure
    options = C::CertificateOptions.new(file: file)

    assert_same options, validator.validate!(options)
    error = assert_raises(HkdfGuard::Options::ValidationError) do
      validator.validate!(C::CertificateOptions.new(file: file(path: "c.p12"), thumbprint: "x"))
    end
    assert_equal 2, error.failures.length
  end
end
