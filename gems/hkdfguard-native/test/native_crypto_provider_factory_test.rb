# frozen_string_literal: true

require_relative "test_helper"

class NativeCryptoProviderFactoryTest < Minitest::Test
  include NativeTest

  F = N::NativeCryptoProviderFactory

  def setup
    @native = FakeNative.new
    @factory = factory(@native)
  end

  def test_open_key_file_probes_and_returns_a_provider
    path = unique_key_file
    provider = @factory.open_key_file(SERVICE, path, :aes_256_gcm)

    assert_equal [path, AES], [provider.key_file_path, provider.algorithm]
    assert_equal [[:encrypt, SERVICE, path, AES]], @native.calls
    assert_equal "hi", provider.decrypt(provider.encrypt(+"hi")).read
  end

  def test_open_key_file_refuses_bad_arguments_before_any_call
    {
      ["bad service", "/k", AES] => ArgumentError,
      [nil, "/k", AES] => ArgumentError,
      [SERVICE, "/k", 9] => ArgumentError,
      [SERVICE, nil, AES] => "The key file path is required.",
      [SERVICE, "", AES] => "The key file path is required.",
      [SERVICE, "/k\0", AES] => "The key file path contains NUL.",
      [SERVICE, "keys/k", AES] => "The key file path 'keys/k' is not fully qualified."
    }.each do |arguments, expected|
      error = assert_raises(ArgumentError) { @factory.open_key_file(*arguments) }
      assert_equal expected, error.message if expected.is_a?(String)
    end

    assert_empty @native.calls
  end

  def test_a_library_without_a_group_is_refused
    @native.capabilities = C::HARDENING
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { @factory.open_key_file(SERVICE, unique_key_file, AES) }
    assert_equal "The installed native HkdfGuard library does not support encrypt and decrypt: it is older than " \
                 "0.9.4, or broken. Install hkdfguard 0.9.4 or later.", error.message
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { @factory.create_native_ephemeral(SERVICE, AES) }
    assert_match(/does not support native ephemeral keys \(wrapped keys\)/, error.message)
    assert_empty @native.calls
  end

  def test_a_key_file_keeps_its_first_algorithm_in_the_process
    path = unique_key_file
    @factory.open_key_file(SERVICE, path, AES)
    @factory.open_key_file(SERVICE, path, AES)

    error = assert_raises(HkdfGuard::InvalidOperationError) { factory.open_key_file(SERVICE, path, CHACHA) }
    assert_equal "Key file '#{path}' of service '#{SERVICE}' was opened in this process with Aes256Gcm, and can't be " \
                 "opened with ChaCha20Poly1305: a DEK has one algorithm for its whole life.", error.message
    assert factory.open_key_file("com.example.other", path, CHACHA), "another service's file is another key"
  end

  def test_a_race_to_the_other_algorithm_closes_the_new_provider
    path = unique_key_file
    @native.answer(:encrypt, lambda do
      F.remember_algorithm("#{SERVICE}\0#{path}", CHACHA)
      I::Result.new(status: S::OK, output: "A" * 40)
    end)

    assert_raises(HkdfGuard::InvalidOperationError) { @factory.open_key_file(SERVICE, path, AES) }
  end

  def test_a_failed_probe_raises_its_open_error
    @native.answer(:encrypt, S::FILE_NOT_FOUND)
    assert_raises(HkdfGuard::FileNotFoundError) { @factory.open_key_file(SERVICE, unique_key_file, AES) }
  end

  def test_windows_compares_key_files_ignoring_case
    windows = factory(@native, platform: :windows)
    path = "C:\\Keys\\#{object_id}-#{rand(1 << 32)}.key"
    windows.open_key_file(SERVICE, path, AES)

    assert_raises(HkdfGuard::InvalidOperationError) { windows.open_key_file(SERVICE, path.upcase, CHACHA) }
    assert factory(@native, platform: :linux).open_key_file(SERVICE, "/#{path.upcase}", CHACHA)
  end

  def test_fully_qualified
    assert F.fully_qualified?("/a", :linux)
    refute F.fully_qualified?("a/b", :mac_os)
    refute F.fully_qualified?("C:\\a", :linux)
    %w[C:\\a c:/a \\\\server\\share //server/share].each do |path|
      assert F.fully_qualified?(path, :windows), "#{path} qualified"
    end
    %w[C:a \\a /a a \\\\\\x].each { |path| refute F.fully_qualified?(path, :windows), "#{path} qualified" }
  end

  def test_create_native_ephemeral_wraps_a_new_dek_and_probes_it
    provider = @factory.create_native_ephemeral(SERVICE, "ChaCha20Poly1305")

    assert_predicate provider, :wrapped?
    assert_equal CHACHA, provider.algorithm
    assert_equal %i[generate_and_wrap_dek encrypt_wrapped], @native.calls.map(&:first)
    assert_equal "hi", provider.decrypt(provider.encrypt(+"hi")).read
  end

  def test_create_native_ephemeral_failures
    assert_raises(ArgumentError) { @factory.create_native_ephemeral("", AES) }
    assert_raises(ArgumentError) { @factory.create_native_ephemeral(SERVICE, :des) }

    @native.answer(:generate_and_wrap_dek, S::KEK_NOT_FOUND)
    error = assert_raises(HkdfGuard::CryptographicError) { @factory.create_native_ephemeral(SERVICE, AES) }
    assert_match(/\AThe native ephemeral key of service '#{SERVICE}': no KEK is provisioned/, error.message)

    @native.answer(:generate_and_wrap_dek, I::Result.new(status: S::OK, output: "".b))
    error = assert_raises(HkdfGuard::CryptographicError) { @factory.create_native_ephemeral(SERVICE, AES) }
    assert_equal "The native ephemeral key of service '#{SERVICE}': the native library reported a payload of 0 bytes.",
                 error.message
  end

  def test_a_failed_probe_releases_the_new_key
    @native.answer(:encrypt_wrapped, S::ALGORITHM_UNSUPPORTED)

    assert_raises(HkdfGuard::PlatformNotSupportedError) { @factory.create_native_ephemeral(SERVICE, CHACHA) }
    assert_equal 1, @native.released.size
  end

  # L27 (second review): a kill during the probe, which isn't a StandardError, still releases the key.
  def test_a_probe_killed_midway_releases_the_new_key
    @native.answer(:encrypt_wrapped, -> { Thread.current.kill })

    Thread.new { @factory.create_native_ephemeral(SERVICE, CHACHA) }.join

    assert_equal 1, @native.released.size
  end

  def test_create_ephemeral_is_managed
    logger = HkdfGuardTest::RecordingLogger.new
    provider = factory(@native, logger: logger).create_ephemeral(:aes_256_gcm)

    assert_instance_of HkdfGuard::CryptoProvider::Managed::InMemoryCryptoProvider, provider
    assert_empty @native.calls
  end

  def test_the_public_factory_uses_the_installed_library_lazily
    factory = F.new

    assert_equal I::HkdfGuardNative, factory.instance_variable_get(:@native)
    assert_raises(NoMethodError) { F.with_native(@native) }
  end
end
