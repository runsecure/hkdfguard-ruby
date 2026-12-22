# frozen_string_literal: true

require_relative "test_helper"

class NativeSecretSourceTest < Minitest::Test
  include NativeTest

  Source = N::NativeSecretSource
  FILES = { "db-password" => "/etc/hkdfguard/db.secret", "tls.pfx_1" => "/etc/hkdfguard/tls.secret" }.freeze

  def setup
    @native = FakeNative.new
    @native.protect("db-password", "pässword")
  end

  def source(files = FILES, platform: :linux, service: SERVICE)
    Source.send(:with_native, @native, service, files, platform: platform)
  end

  def test_secret_names
    %w[a db-password tls.pfx_1 0].each { assert Source.valid_secret_name?(_1), "#{_1} valid" }

    assert Source.valid_secret_name?("a" * 64)
    [nil, "", "A", "db password", "ä", "a" * 65, :db].each { refute Source.valid_secret_name?(_1), _1.inspect }
  end

  def test_decrypt_reads_and_unwraps_every_time
    secrets = source

    assert_equal "pässword", secrets.decrypt("db-password")
    assert_equal Encoding::UTF_8, secrets.decrypt("DB-Password").encoding
    bytes = secrets.decrypt_bytes("db-password")

    assert_equal "pässword".b, bytes.read
    assert_equal 3, @native.called(:open_secret_file).size
    assert_equal [:unwrap_secret, SERVICE, "db-password", "wrapped:/etc/hkdfguard/db.secret"], @native.calls.last
  ensure
    bytes&.close
  end

  def test_an_unknown_name_is_missing
    secrets = source

    assert_nil secrets.decrypt("other")
    assert_nil secrets.decrypt_bytes("other")
    assert_nil secrets.max_decrypted_length("other")
    assert_equal 256, secrets.max_decrypted_length("TLS.PFX_1")
    assert_empty @native.calls
    [-> { secrets.decrypt(nil) }, -> { secrets.max_decrypted_length(nil) }].each do |call|
      assert_equal "name is required.", assert_raises(ArgumentError, &call).message
    end
  end

  def test_a_secret_that_isnt_text_is_refused_as_text
    @native.protect("db-password", "\xFF\xFE")
    secrets = source

    error = assert_raises(ArgumentError) { secrets.decrypt("db-password") }
    assert_equal "The secret isn't UTF-8 text; read it as bytes.", error.message
    assert_equal "\xFF\xFE".b, secrets.decrypt_bytes("db-password").read
  end

  def test_native_failures
    secrets = source
    @native.answer(:open_secret_file, S::FILE_UNTRUSTED)
    error = assert_raises(HkdfGuard::UnauthorizedAccessError) { secrets.decrypt("db-password") }
    assert_match(%r{\AProtected-secret file '/etc/hkdfguard/db.secret' \(secret 'db-password'\) of service},
                 error.message)

    error = assert_raises(HkdfGuard::CryptographicError) { secrets.decrypt("tls.pfx_1") }
    assert_match(/the secret could not be unwrapped - wrong service or secret name/, error.message)

    @native.answer(:open_secret_file, I::Result.new(status: S::OK, output: "".b))
    error = assert_raises(HkdfGuard::CryptographicError) { secrets.decrypt_bytes("db-password") }
    assert_match(/reported a payload of 0 bytes\.\z/, error.message)

    @native.protect("db-password", "")
    error = assert_raises(HkdfGuard::CryptographicError) { secrets.decrypt_bytes("db-password") }
    assert_match(/reported a secret of 0 bytes\.\z/, error.message)
  end

  def test_construction_checks_everything
    assert_raises(ArgumentError) { source(service: "bad service") }
    assert_equal "protected_secret_files is required.", assert_raises(ArgumentError) { source(nil) }.message
    error = assert_raises(ArgumentError) { source({ "DB" => "/x" }) }
    assert_equal "'DB' isn't a secret name: 1 to 64 lowercase ASCII letters, digits, '.', '_' and '-', exactly as " \
                 "given to hkdfguard protect -sid.", error.message
    [nil, "", "rel/x", "/x\0"].each do |path|
      error = assert_raises(ArgumentError) { source({ "db" => path }) }
      assert_equal "The protected-secret file for 'db' must be a fully qualified path, not '#{path}'.", error.message
    end
    assert source({ "db" => "C:\\secrets\\db.secret" }, platform: :windows).max_decrypted_length("db")
  end

  def test_the_map_is_copied
    files = { "db-password" => +"/etc/hkdfguard/db.secret" }
    secrets = source(files)
    files["db-password"] << ".old"
    files["new"] = "/x"

    assert_equal "pässword", secrets.decrypt("db-password")
    assert_nil secrets.max_decrypted_length("new")
  end

  def test_only_a_library_with_secrets_can_be_used
    @native.capabilities = C::AEAD | C::WRAPPED
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { source }
    assert_equal Source.no_secrets_message(true), error.message
    assert_match(/old/, error.message)
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { source(platform: :mac_os) }
    assert_equal "Protected-secret files are Linux only. On macOS and Windows, keep the key's password as a " \
                 "protected value (in ProtectedConfiguration or a secrets file), or read the keychain or " \
                 "certificate store through CertificateOptionsLoader's store_reader.", error.message
  end

  def test_the_public_constructor_uses_the_installed_library
    I::HkdfGuardNative.stub(:capabilities, C::AEAD | C::SECRETS) do
      # Paths fully qualified on this host: the public constructor checks them for its own platform.
      files = FILES.transform_values { File.expand_path(_1) }

      assert_equal 256, Source.new(SERVICE, files).max_decrypted_length("db-password")
    end
    assert_raises(NoMethodError) { Source.with_native(@native, SERVICE, FILES) }
  end
end
