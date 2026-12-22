# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "minitest/mock"
require_relative "../../../test/support/telemetry"
require "hkdfguard/native"

module NativeTest
  N = HkdfGuard::Native
  I = HkdfGuard::Native::Interop
  S = I::NativeStatus
  C = I::NativeCapabilities
  AES = HkdfGuard::Abstractions::AeadAlgorithm::AES_256_GCM
  CHACHA = HkdfGuard::Abstractions::AeadAlgorithm::CHACHA20_POLY1305
  SERVICE = "com.example.orders"
  KEY_FILE = "/keys/orders.key"

  # The native calls this gem makes, as NativeBinding answers them, over real managed AEAD: one key
  # per key file path or payload, per algorithm. A call can be told what to answer instead (a status,
  # or a Result) with answer(:encrypt, ...), consumed in order.
  class FakeNative
    attr_accessor :capabilities, :describe_error
    attr_reader :calls, :released

    def initialize(capabilities: C::AEAD | C::SECRETS | C::HARDENING | C::WRAPPED)
      @capabilities = capabilities
      @keys = {}
      @answers = Hash.new { |hash, name| hash[name] = [] }
      @calls = []
      @released = []
      @secrets = {}
      @payloads = 0
    end

    def answer(function, *answers) = @answers[function].concat(answers)
    def protect(name, secret) = @secrets[name] = secret.b
    def called(function) = @calls.select { _1.first == function }

    def encrypt(service, path, algorithm, aad, plaintext)
      respond(:encrypt, [service, path, algorithm], plaintext) { seal(path, algorithm, aad, plaintext) }
    end

    def decrypt(service, path, algorithm, aad, value)
      respond(:decrypt, [service, path, algorithm]) { unseal(path, algorithm, aad, value) }
    end

    def generate_and_wrap_dek(service)
      respond(:generate_and_wrap_dek, [service]) { ok("payload-#{@payloads += 1}".b.ljust(133, "\0")) }
    end

    def encrypt_wrapped(service, payload, algorithm, aad, plaintext)
      respond(:encrypt_wrapped, [service, payload.read, algorithm], plaintext) do
        seal(payload.read, algorithm, aad, plaintext)
      end
    end

    def decrypt_wrapped(service, payload, algorithm, aad, value)
      respond(:decrypt_wrapped, [service, payload.read, algorithm]) { unseal(payload.read, algorithm, aad, value) }
    end

    def release_wrapped_key(service, payload)
      @released << payload.read
      respond(:release_wrapped_key, [service]) { S::OK }
    end

    def open_secret_file(path)
      respond(:open_secret_file, [path]) { ok("wrapped:#{path}".b) }
    end

    def unwrap_secret(service, name, wrapped)
      respond(:unwrap_secret, [service, name, wrapped]) do
        secret = @secrets.fetch(name) { next Result.new(status: S::PAYLOAD_AUTH_FAILED, output: nil) }
        secret.is_a?(I::Result) ? secret : ok(HkdfGuard::SecretBuffer.from(secret.dup))
      end
    end

    def describe(status)
      raise describe_error if describe_error

      I::StatusDescriptions.describe(status, :linux)
    end

    Result = I::Result

    private

    def ok(output) = Result.new(status: S::OK, output: output)

    def respond(function, arguments, plaintext = nil)
      @calls << [function, *arguments]
      answer = @answers[function].shift
      return yield if answer.nil?

      HkdfGuard::Plaintext.wipe(plaintext) if plaintext
      return answer.call if answer.respond_to?(:call)

      answer.is_a?(Integer) && function != :release_wrapped_key ? Result.new(status: answer, output: nil) : answer
    end

    def key(id, algorithm)
      @keys[[id, algorithm.value]] ||= HkdfGuard::CryptoProvider::Managed::InMemoryCryptoProvider.create(algorithm)
    end

    def seal(id, algorithm, aad, plaintext) = ok(key(id, algorithm).encrypt(plaintext, aad))

    def unseal(id, algorithm, aad, value)
      ok(key(id, algorithm).decrypt(value, aad))
    rescue HkdfGuard::AuthenticationTagMismatchError
      Result.new(status: S::CIPHERTEXT_AUTH_FAILED, output: nil)
    end
  end

  def factory(native = FakeNative.new, logger: nil, platform: :linux)
    N::NativeCryptoProviderFactory.send(:with_native, native, logger: logger, platform: platform)
  end

  # A key file path no other test has opened: the factory remembers algorithms for the process.
  def unique_key_file = "/keys/#{object_id}-#{rand(1 << 32)}.key"
end
