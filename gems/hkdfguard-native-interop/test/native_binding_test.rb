# frozen_string_literal: true

require "timeout"
require_relative "test_helper"

class NativeBindingTest < Minitest::Test
  include InteropTest

  AES = HkdfGuard::Abstractions::AeadAlgorithm::AES_256_GCM
  CHACHA = HkdfGuard::Abstractions::AeadAlgorithm::CHACHA20_POLY1305

  def test_aead_value_length_follows_the_header_macro
    assert_equal 40, I::NativeBinding.aead_value_length(0)
    assert_equal 44, I::NativeBinding.aead_value_length(5)
    assert_equal 2_147_483_644, I::NativeBinding.aead_value_length(I::NativeBinding::AEAD_MAX_PLAINTEXT_LENGTH)
    [-1, I::NativeBinding::AEAD_MAX_PLAINTEXT_LENGTH + 1, 1.5, nil].each do |bad|
      error = assert_raises(ArgumentError) { I::NativeBinding.aead_value_length(bad) }
      assert_equal "The plaintext length must be between 0 and 1610612705.", error.message
    end
  end

  def test_the_facade_exposes_the_header_constants
    n = I::HkdfGuardNative

    assert_equal [28, 1_610_612_705, 256, 64, 510, 284, 1],
                 [n::AEAD_OVERHEAD, n::AEAD_MAX_PLAINTEXT_LENGTH, n::SECRET_MAX_LENGTH, n::SECRET_NAME_MAX_LENGTH,
                  n::SECRET_WRAPPED_MAX_LENGTH, n::WRAPPED_MAX_LENGTH, n::HARDEN_REQUIRE_PROTECTED_SIGNATURE]
  end

  def test_encrypt_passes_every_argument_and_returns_the_value
    seen = nil
    library = FakeLibrary.new(encrypt: lambda do |service, path, algorithm, aad, aad_len, pt, pt_len, out, len|
      seen = [CArgs.string(service), CArgs.string(path), algorithm, CArgs.bytes(aad, aad_len),
              CArgs.bytes(pt, pt_len), CArgs.capacity(len)]
      CArgs.write(out, len, "#{'A' * 44}\0", count: 44)
    end)
    plaintext = HkdfGuardTest.bytes("hello")

    result = library.native_binding.encrypt("svc", "/keys/k", CHACHA, "aad", plaintext)

    assert_predicate result, :ok?
    assert_equal "A" * 44, result.output
    assert_equal ["svc", "/keys/k", 2, "aad", "hello", 45], seen
    assert_equal "\0" * 5, plaintext, "the caller's plaintext is wiped"
  end

  def test_decrypt_returns_the_plaintext_in_a_secret_buffer
    seen = nil
    library = FakeLibrary.new(decrypt: lambda do |_s, _p, algorithm, _a, _al, value, value_len, out, len|
      seen = [algorithm, CArgs.bytes(value, value_len), CArgs.capacity(len)]
      CArgs.write(out, len, "hello")
    end)

    result = library.native_binding.decrypt("svc", "/keys/k", :aes_256_gcm, "", "V" * 44)

    assert_equal [1, "V" * 44, 5], seen
    assert_kind_of HkdfGuard::SecretBuffer, result.output
    assert_equal "hello", result.output.read
  ensure
    result&.output&.close
  end

  def test_a_failure_status_drops_the_output
    library = FakeLibrary.new(decrypt: lambda do |*, out, len|
      CArgs.write(out, len, "partial")
      S::CIPHERTEXT_AUTH_FAILED
    end)

    result = library.native_binding.decrypt("svc", "/k", AES, "aad", "V" * 44)

    refute_predicate result, :ok?
    assert_equal S::CIPHERTEXT_AUTH_FAILED, result.status
    assert_nil result.output
  end

  def test_an_impossible_count_raises_and_discards_the_output
    [-1, 46].each do |count|
      library = FakeLibrary.new(encrypt: ->(*, out, len) { CArgs.write(out, len, "", count: count) })
      error = assert_raises(HkdfGuard::CryptographicError) do
        library.native_binding.encrypt("svc", "/k", AES, "", HkdfGuardTest.bytes("hello"))
      end
      assert_equal "hkdfguard_encrypt reported #{count} bytes written into a 45-byte buffer; the result was discarded.",
                   error.message
    end
  end

  # L27 (second review): an unwind that isn't a StandardError, arriving after the native side has
  # written the plaintext, still closes the output buffer.
  def test_a_kill_or_timeout_after_the_call_closes_the_output
    {
      kill: ->(run) { Thread.new { run.call { Thread.current.kill } }.join },
      timeout: ->(run) { assert_raises(Timeout::Error) { Timeout.timeout(0.05) { run.call { sleep 5 } } } }
    }.each do |how, interrupt|
      library = FakeLibrary.new(decrypt: ->(*, out, len) { CArgs.write(out, len, "hello") })
      binding = library.native_binding
      outputs = []
      interrupt.call(lambda do |&interruption|
        binding.define_singleton_method(:complete) do |_status, _written, output, *|
          outputs << output
          interruption.call
        end
        binding.decrypt("svc", "/keys/k", :aes_256_gcm, "", "V" * 44)
      end)

      assert_equal 1, outputs.size, how
      assert_predicate outputs.first, :closed?, "#{how}: the output buffer is closed"
    end
  end

  def test_an_unknown_algorithm_is_refused_before_the_call
    library = FakeLibrary.new

    assert_raises(ArgumentError) { library.native_binding.encrypt("svc", "/k", 3, "", HkdfGuardTest.bytes("x")) }
    refute library.called?(:encrypt)
  end

  def test_strings_the_header_calls_invalid_are_refused
    binding = FakeLibrary.new.native_binding
    {
      [nil, "/k"] => "service is required.",
      ["svc", nil] => "key_file_path is required.",
      ["s\0vc", "/k"] => "The service contains a NUL character.",
      ["svc", "/k\0"] => "The key_file_path contains a NUL character."
    }.each do |(service, path), message|
      error = assert_raises(ArgumentError) { binding.decrypt(service, path, AES, "", "V" * 44) }
      assert_equal message, error.message
    end
    assert_raises(ArgumentError) { binding.decrypt("\xFF".b.force_encoding("UTF-8"), "/k", AES, "", "V" * 44) }
  end

  def test_aead_calls_return_not_supported_without_the_group
    library = FakeLibrary.new(exported: I::FiddleApi::EXPORTS.keys - ["hkdfguard_decrypt"])
    binding = library.native_binding
    plaintext = HkdfGuardTest.bytes("hi")

    assert_equal S::NOT_SUPPORTED, binding.encrypt("svc", "/k", AES, "", plaintext).status
    assert_equal "\0\0", plaintext
    assert_equal S::NOT_SUPPORTED, binding.decrypt("svc", "/k", AES, "", "V" * 40).status
    assert_empty library.calls
  end

  def test_wrapped_calls
    payload = "P".b * 133
    library = FakeLibrary.new(
      generate_and_wrap_dek: lambda do |service, out, len|
        assert_equal ["svc", 284], [CArgs.string(service), CArgs.capacity(len)]
        CArgs.write(out, len, payload)
      end,
      encrypt_wrapped: lambda do |_s, w, w_len, algorithm, _a, _al, pt, pt_len, out, len|
        assert_equal [payload, 2, "hello"], [CArgs.bytes(w, w_len), algorithm, CArgs.bytes(pt, pt_len)]
        CArgs.write(out, len, "B" * 44)
      end,
      decrypt_wrapped: lambda do |_s, w, w_len, algorithm, a, a_len, _v, _vl, out, len|
        assert_equal [payload, 1, "aad"], [CArgs.bytes(w, w_len), algorithm, CArgs.bytes(a, a_len)]
        CArgs.write(out, len, "hello")
      end,
      wrapped_key_release: lambda do |_s, w, w_len|
        assert_equal payload, CArgs.bytes(w, w_len)
        S::OK
      end
    )
    binding = library.native_binding

    assert_equal payload, binding.generate_and_wrap_dek("svc").output
    assert_equal "B" * 44, binding.encrypt_wrapped("svc", payload, CHACHA, "aad", HkdfGuardTest.bytes("hello")).output
    plaintext = binding.decrypt_wrapped("svc", payload, AES, "aad", "B" * 44).output

    assert_equal "hello", plaintext.read
    plaintext.close

    assert_equal S::OK, binding.release_wrapped_key("svc", payload)
  end

  def test_a_secret_buffer_input_is_passed_where_it_is
    seen = nil
    payload = HkdfGuard::SecretBuffer.from(+"wrapped payload")
    library = FakeLibrary.new(encrypt_wrapped: lambda do |_s, w, w_len, _alg, _a, _al, pt, pt_len, out, len|
      seen = [w.to_i, CArgs.bytes(w, w_len), CArgs.bytes(pt, pt_len)]
      CArgs.write(out, len, "B" * 44)
    end)
    plaintext = HkdfGuard::SecretBuffer.from(+"hello")

    library.native_binding.encrypt_wrapped("svc", payload, AES, "", plaintext)

    assert_equal [payload.pointer.to_i, "wrapped payload", "hello"], seen
    assert_predicate plaintext, :zero?
    refute_predicate payload, :closed?, "the caller's buffer stays the caller's"
  ensure
    payload&.close
    plaintext&.close
  end

  def test_wrapped_calls_return_not_supported_without_the_group
    library = FakeLibrary.new(exported: I::FiddleApi::EXPORTS.keys - ["hkdfguard_wrapped_key_release"])
    binding = library.native_binding

    assert_equal S::NOT_SUPPORTED, binding.generate_and_wrap_dek("svc").status
    assert_equal S::NOT_SUPPORTED, binding.encrypt_wrapped("svc", "p", AES, "", HkdfGuardTest.bytes("x")).status
    assert_equal S::NOT_SUPPORTED, binding.decrypt_wrapped("svc", "p", AES, "", "V" * 40).status
    assert_equal S::NOT_SUPPORTED, binding.release_wrapped_key("svc", "p")
    assert_empty library.calls
  end

  def test_secret_calls
    wrapped = "W".b * 300
    library = FakeLibrary.new(
      open_secret_file: lambda do |path, out, len|
        assert_equal ["/etc/secret", 510], [CArgs.string(path), CArgs.capacity(len)]
        CArgs.write(out, len, wrapped)
      end,
      unwrap_secret: lambda do |service, name, w, w_len, out, len|
        assert_equal ["svc", "db", wrapped, 256],
                     [CArgs.string(service), CArgs.string(name), CArgs.bytes(w, w_len), CArgs.capacity(len)]
        CArgs.write(out, len, "s3cret")
      end
    )
    binding = library.native_binding

    assert_equal wrapped, binding.open_secret_file("/etc/secret").output
    secret = binding.unwrap_secret("svc", "db", wrapped).output

    assert_equal "s3cret", secret.read
    secret.close
  end

  def test_secret_calls_return_not_supported_without_the_group
    library = FakeLibrary.new(exported: I::FiddleApi::EXPORTS.keys - ["hkdfguard_unwrap_secret"])
    binding = library.native_binding

    assert_equal S::NOT_SUPPORTED, binding.open_secret_file("/s").status
    assert_equal S::NOT_SUPPORTED, binding.unwrap_secret("svc", "db", "w").status
    assert_empty library.calls
  end

  def test_harden_process_passes_the_flags_unsigned
    flags = nil
    library = FakeLibrary.new(harden_process: ->(f) { (flags = f) && S::PROCESS_HARDENING_FAILED })

    assert_equal S::PROCESS_HARDENING_FAILED, library.native_binding.harden_process(0xFFFF_FFFF)
    assert_equal 0xFFFF_FFFF, flags
    without = FakeLibrary.new(exported: I::FiddleApi::EXPORTS.keys - ["hkdfguard_harden_process_with_flags"])

    assert_equal S::NOT_SUPPORTED, without.native_binding.harden_process(0)
  end
end
