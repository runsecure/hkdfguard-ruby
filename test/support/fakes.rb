# frozen_string_literal: true

require "openssl"

module HkdfGuardTest
  # A real AES-256-GCM key speaking the value form, independent of the crypto provider gems: a
  # reference the gems' own tests can compare against.
  class FakeKey
    include HkdfGuard::Abstractions::CryptoProvider
    include HkdfGuard::Abstractions::DataEncryptionKey

    attr_reader :algorithm, :encryptions, :closed

    def initialize(key = Random.urandom(32))
      @key = key
      @algorithm = HkdfGuard::Abstractions::AeadAlgorithm::AES_256_GCM
      @encryptions = 0
      @closed = false
    end

    def encrypt(plaintext, aad = "")
      HkdfGuard::Plaintext.consume(plaintext) do |bytes|
        raise HkdfGuard::ObjectDisposedError, "closed" if closed

        @encryptions += 1
        cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
        cipher.key = @key
        nonce = Random.urandom(12)
        cipher.iv = nonce
        cipher.auth_data = aad.b
        sealed = nonce + (bytes.empty? ? "".b : cipher.update(bytes)) + cipher.final + cipher.auth_tag
        HkdfGuard::Abstractions::AeadValue.encode(sealed)
      end
    end

    def decrypt(value, aad = "")
      sealed = HkdfGuard::Abstractions::AeadValue.decode(value)
      raise HkdfGuard::AuthenticationTagMismatchError, "malformed" if sealed.nil?

      cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      cipher.key = @key
      cipher.iv = sealed.byteslice(0, 12)
      cipher.auth_tag = sealed.byteslice(-16, 16)
      cipher.auth_data = aad.b
      body = sealed.byteslice(12, sealed.bytesize - 28)
      # The update's output is wiped too, so a heap scan (HeapScan) sees only the library's copies.
      updated = body.empty? ? "".b : cipher.update(body)
      plaintext = updated + cipher.final
      HkdfGuard::ArrayUtility.zero_memory(updated)
      HkdfGuard::SecretBuffer.from(plaintext)
    rescue OpenSSL::Cipher::CipherError
      raise HkdfGuard::AuthenticationTagMismatchError, "The tag doesn't match."
    end

    def close
      @closed = true
      nil
    end
  end

  # A ring of FakeKeys: rotate adds a version and calls the callbacks, retire drops one.
  class FakeKeyRing
    include HkdfGuard::Abstractions::KeyRing

    attr_reader :keys
    attr_accessor :closed

    def initialize(versions = [1])
      @keys = versions.to_h { |version| [version, FakeKey.new] }
      @callbacks = []
      @closed = false
    end

    def current_version
      raise HkdfGuard::ObjectDisposedError, "The key ring has been closed." if closed

      keys.keys.max
    end

    def current = [current_version, keys[current_version]]

    def get(version)
      keys.fetch(version) { raise HkdfGuard::KeyNotFoundError, "No key is registered for version #{version}." }
    end

    def add_rotation_callback(&block)
      @callbacks << block
    end

    def rotate
      version = current_version + 1
      keys[version] = FakeKey.new
      @callbacks.each { |callback| callback.call(version) }
      version
    end

    def retire(version) = keys.delete(version)
  end
end
