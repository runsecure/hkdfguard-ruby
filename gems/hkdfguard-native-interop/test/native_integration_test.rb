# frozen_string_literal: true

require_relative "test_helper"
require_relative "../../../test/support/native_environment"

# Real calls against the installed native library and a provisioned service. Skipped, never passed,
# where either isn't there.
class NativeIntegrationTest < Minitest::Test
  include InteropTest
  include HkdfGuardTest::NativeIntegration

  N = I::HkdfGuardNative
  ALGORITHMS = %i[aes_256_gcm chacha20_poly1305].freeze

  def payload = (@payload ||= N.generate_and_wrap_dek(@service).tap { assert_predicate _1, :ok? }.output)

  def teardown
    N.release_wrapped_key(@service, @payload) if @payload
    super
  end

  def test_the_library_loads_from_its_install_location_and_reports_its_groups
    if I::Platform.current == :mac_os
      assert_includes [I::MacOs::Loader::SYSTEM_PATH, I::MacOs::Loader.user_path(Dir.home)],
                      N.library_path
    end

    assert C.has?(N.capabilities, C::AEAD | C::HARDENING | C::WRAPPED)
    assert_equal I::Platform.current == :linux, C.has?(N.capabilities, C::SECRETS)
    version = N.library_version

    assert(version.nil? || Gem::Version.new(version) >= Gem::Version.new("0.9.4"), "version #{version}")
  end

  def test_a_wrapped_key_round_trips_under_each_algorithm
    ALGORITHMS.each do |algorithm|
      ["", "hello", "x" * 1000].each do |text|
        sealed = N.encrypt_wrapped(@service, payload, algorithm, "aad", text.dup)

        assert_predicate sealed, :ok?
        assert_equal N.aead_value_length(text.bytesize), sealed.output.bytesize
        assert HkdfGuard::Abstractions::AeadValue.canonical?(sealed.output)

        opened = N.decrypt_wrapped(@service, payload, algorithm, "aad", sealed.output)

        assert_predicate opened, :ok?
        assert_equal text.b, opened.output.read
        opened.output.close
      end
    end
  end

  def test_altered_values_are_refused_with_no_output
    sealed = N.encrypt_wrapped(@service, payload, :aes_256_gcm, "aad", +"hello").output
    flipped = sealed.dup.tap { _1[20] = _1[20] == "A" ? "B" : "A" }
    {
      ["aad", flipped, :aes_256_gcm] => S::CIPHERTEXT_AUTH_FAILED,
      ["aad", sealed[0..-5], :aes_256_gcm] => S::CIPHERTEXT_AUTH_FAILED,
      ["aaX", sealed, :aes_256_gcm] => S::CIPHERTEXT_AUTH_FAILED,
      ["aad", sealed, :chacha20_poly1305] => S::CIPHERTEXT_AUTH_FAILED,
      ["aad", "!" * 44, :aes_256_gcm] => S::CIPHERTEXT_MALFORMED
    }.each do |(aad, value, algorithm), status|
      result = N.decrypt_wrapped(@service, payload, algorithm, aad, value)

      assert_equal status, result.status, [aad, value, algorithm].inspect
      assert_nil result.output
    end
  end

  def test_a_payload_opens_only_intact_and_under_its_own_service
    tampered = payload.dup.tap { _1.setbyte(40, _1.getbyte(40) ^ 1) }

    assert_equal S::PAYLOAD_AUTH_FAILED, N.encrypt_wrapped(@service, tampered, :aes_256_gcm, "", +"x").status
    assert_equal S::PAYLOAD_MALFORMED, N.encrypt_wrapped(@service, payload[0, 10], :aes_256_gcm, "", +"x").status
    other = HkdfGuardTest::NativeEnvironment.other_service

    refute_predicate N.encrypt_wrapped(other, payload, :aes_256_gcm, "", +"x"), :ok?
  end

  def test_services_are_checked
    assert_equal S::KEK_NOT_FOUND, N.generate_and_wrap_dek(HkdfGuardTest::NativeEnvironment::UNPROVISIONED_SERVICE).status
    assert_equal S::INVALID_SERVICE_NAME, N.generate_and_wrap_dek("bad name!").status
    assert_equal S::INVALID_SERVICE_NAME, N.generate_and_wrap_dek("").status
    assert_raises(ArgumentError) { N.generate_and_wrap_dek("svc\0") }
  end

  def test_release_ends_the_session_and_may_be_repeated
    assert_equal S::OK, N.release_wrapped_key(@service, payload)
    assert_equal S::OK, N.release_wrapped_key(@service, payload)
  end

  def test_secret_files_exist_only_on_linux
    skip "Protected-secret files are the Linux library's" if I::Platform.current == :linux

    assert_equal S::NOT_SUPPORTED, N.open_secret_file("/nonexistent").status
  end

  def test_describe_uses_this_platforms_text
    assert_equal I::StatusDescriptions.describe(S::KEK_NOT_FOUND, I::Platform.current), N.describe(S::KEK_NOT_FOUND)
  end
end

# Process hardening changes the whole test process, so it runs only when asked for, on its own.
class NativeProcessHardeningIntegrationTest < Minitest::Test
  include InteropTest
  include HkdfGuardTest::NativeIntegration

  def setup
    super
    return if ENV["HKDFGUARD_TEST_PROCESS_HARDENING"] == "1"

    skip "Set HKDFGUARD_TEST_PROCESS_HARDENING=1 to harden the test process"
  end

  def test_hardening_applies_and_a_protected_signature_is_enforced
    assert_nil I::ProcessHardening.apply
    skip unless I::Platform.current == :mac_os

    # A stock ruby binary has no Hardened Runtime signature, so the strict form must refuse.
    error = assert_raises(HkdfGuard::InvalidOperationError) do
      I::ProcessHardening.apply(I::ProcessHardening::REQUIRE_PROTECTED_SIGNATURE)
    end
    assert_match(/status -20/, error.message)
  end
end
