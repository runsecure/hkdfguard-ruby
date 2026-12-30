# frozen_string_literal: true

require_relative "test_helper"

class NativeErrorsTest < Minitest::Test
  include NativeTest

  E = N::NativeErrors

  def key_file = N::NativeKeyIdentity.new(service_name: SERVICE, key_file_path: KEY_FILE, algorithm: AES)
  def ephemeral = N::NativeKeyIdentity.new(service_name: SERVICE, key_file_path: nil, algorithm: CHACHA)
  def secret = N::NativeKeyIdentity.for_secret(SERVICE, "/etc/s.secret", "db-password")

  def native = @native ||= FakeNative.new

  def map(status, phase = :open, key = key_file, platform: :linux)
    E.map(status, phase, key, native, platform: platform)
  end

  def detail(status) = "#{I::StatusDescriptions.describe(status, :linux)} (native status #{S.name(status)}, #{status})"

  def test_identity_names_the_key
    assert_equal "Key file '/keys/orders.key' of service 'com.example.orders'", key_file.to_s
    assert_equal "The native ephemeral key of service 'com.example.orders'", ephemeral.to_s
    assert_equal "Protected-secret file '/etc/s.secret' (secret 'db-password') of service 'com.example.orders'",
                 secret.to_s
    assert_nil secret.algorithm
  end

  def test_file_statuses_on_open
    error = map(S::FILE_NOT_FOUND)

    assert_instance_of HkdfGuard::FileNotFoundError, error
    assert_equal KEY_FILE, error.path
    assert_equal "#{key_file}: the key file was not found. #{detail(S::FILE_NOT_FOUND)}", error.message

    [S::FILE_ACCESS_DENIED, S::FILE_UNTRUSTED].each do |status|
      assert_equal "#{key_file}: the key file was refused. #{detail(status)}", map(status).message
      assert_instance_of HkdfGuard::UnauthorizedAccessError, map(status)
    end
    assert_equal "#{key_file}: #{E::OUTSIDE_ROOTS_ADVICE} #{detail(S::FILE_OUTSIDE_ROOTS)}",
                 map(S::FILE_OUTSIDE_ROOTS).message
    [S::FILE_TOO_SHORT, S::FILE_TOO_LONG, S::FILE_PLAINTEXT_KEY, S::FILE_MALFORMED].each do |status|
      assert_instance_of HkdfGuard::InvalidDataError, map(status)
      assert_match(/the key file is not a valid key file\./, map(status).message)
    end
    assert_instance_of IOError, map(S::FILE_IO)
    assert_match(/the protected-secret file could not be read/, map(S::FILE_IO, :open, secret).message)
  end

  def test_file_statuses_during_a_call_are_wrapped
    error = map(S::FILE_NOT_FOUND, :encrypt)

    assert_instance_of HkdfGuard::CryptographicError, error
    assert_instance_of HkdfGuard::FileNotFoundError, error.cause
    assert_equal "#{key_file} could not be reopened. #{error.cause.message}", error.message
  end

  def test_policy_statuses_name_this_platforms_setting
    assert_match(/\AKey access is suspended: the native library could not refresh #{Regexp.escape(key_file.to_s)}/,
                 map(S::SESSION_SUSPENDED).message)
    assert_match(/policy's \[session\] max_sessions is reached/, map(S::SESSION_LIMIT_REACHED).message)
    assert_match(/policy's SessionMaxWrappedSessions is reached/,
                 map(S::SESSION_LIMIT_REACHED, :open, ephemeral, platform: :mac_os).message)
    assert_match(/policy's SessionMaxSessions is reached/, map(S::SESSION_LIMIT_REACHED, platform: :windows).message)

    limit = map(S::ENCRYPTION_LIMIT_REACHED, :encrypt)

    assert_instance_of HkdfGuard::EncryptionLimitReachedError, limit
    assert_match(/has reached its encryption limit; values under it still decrypt\./, limit.message)
    rotation = map(S::KEY_ROTATION_REQUIRED, :encrypt, platform: :windows)

    assert_instance_of HkdfGuard::EncryptionLimitReachedError, rotation
    assert_match(/passed the native policy's PayloadEncryptMaxAgeSeconds and no longer encrypts/, rotation.message)
    assert_match(/policy's \[payloads\] max_age_seconds, or its DEK is dated in the future/,
                 map(S::PAYLOAD_EXPIRED).message)

    assert_includes map(S::MEMORY_PROTECTION_FAILED).message,
                    "as the policy's require_locked_memory / use_secretmem demand. " \
                    "#{detail(S::MEMORY_PROTECTION_FAILED)}"
    assert_match(/SessionRequireLockedMemory demand\. /, map(S::MEMORY_PROTECTION_FAILED, platform: :mac_os).message)
    windows = map(S::MEMORY_PROTECTION_FAILED, platform: :windows).message

    assert_includes windows,
                    "SessionRequireLockedMemory / SessionUseVbsEnclave demand.#{E::WINDOWS_WORKING_SET_ADVICE} "
    assert_includes windows, "call HkdfGuard::Native::Interop::SessionMemory.reserve(sessions) with the sessions"
  end

  def test_key_statuses
    assert_instance_of HkdfGuard::PlatformNotSupportedError, map(S::ALGORITHM_UNSUPPORTED)
    assert_instance_of HkdfGuard::CryptographicError, map(S::ALGORITHM_UNSUPPORTED, :decrypt)
    assert_match(/can't use Aes256Gcm\./, map(S::ALGORITHM_UNSUPPORTED).message)
    assert_match(/refused a value as malformed; this is a bug/, map(S::CIPHERTEXT_MALFORMED).message)

    mismatch = map(S::CIPHERTEXT_AUTH_FAILED, :decrypt, ephemeral)

    assert_instance_of HkdfGuard::AuthenticationTagMismatchError, mismatch
    assert_equal "#{ephemeral}: the value was altered, its AAD differs, or it was encrypted under another algorithm " \
                 "or DEK than this key's (ChaCha20Poly1305).", mismatch.message

    assert_match(/the wrapped DEK failed authentication under the service's KEK/, map(S::PAYLOAD_AUTH_FAILED).message)
    [S::PAYLOAD_MALFORMED, S::PAYLOAD_UNSUPPORTED, S::KEK_FINGERPRINT_MISMATCH].each do |status|
      assert_match(/the native library refused the wrapped DEK\./, map(status).message)
    end
    assert_match(/no KEK is provisioned for service 'com.example.orders' \(hkdfguard provision\)/,
                 map(S::KEK_NOT_FOUND).message)
    assert_match(/may not use the KEK of service 'com.example.orders'/, map(S::KEK_ACCESS_DENIED).message)
    assert_instance_of HkdfGuard::PlatformNotSupportedError, map(S::NOT_SUPPORTED)
    [S::INVALID_ARGUMENT, S::BUFFER_TOO_SMALL].each do |status|
      assert_match(/refused the call's arguments; this is a bug in the binding/, map(status).message)
    end
    assert_equal "#{key_file}: the native library failed. #{detail(S::PROVIDER_ERROR)}", map(S::PROVIDER_ERROR).message
  end

  def test_the_detail_falls_back_to_the_code
    assert_equal "#{key_file}: the native library failed. (native status -7, -7)", map(-7).message
    native.describe_error = RuntimeError.new("describe broke")

    assert_equal "#{key_file}: the native library failed. (native status ProviderError, -4)",
                 map(S::PROVIDER_ERROR).message
  end

  def test_secret_statuses
    auth = E.map_secret(S::PAYLOAD_AUTH_FAILED, secret, native)

    assert_instance_of HkdfGuard::CryptographicError, auth
    assert_equal "#{secret}: the secret could not be unwrapped - wrong service or secret name, or the file was " \
                 "altered. #{detail(S::PAYLOAD_AUTH_FAILED)}", auth.message
    missing = E.map_secret(S::FILE_NOT_FOUND, secret, native, platform: :linux)

    assert_instance_of HkdfGuard::FileNotFoundError, missing
    assert_match(/the protected-secret file was not found/, missing.message)
  end

  def test_policy_setting
    assert_equal %w[l m m w], [E.policy_setting(:linux, "l", "m"), E.policy_setting(:mac_os, "l", "m"),
                               E.policy_setting(:windows, "l", "m"), E.policy_setting(:windows, "l", "m", "w")]
    assert_equal "m", E.policy_setting(:other, "l", "m", "w")
  end
end
