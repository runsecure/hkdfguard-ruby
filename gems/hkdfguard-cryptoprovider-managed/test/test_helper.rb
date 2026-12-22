# frozen_string_literal: true

require_relative "../../../test/support/helper"
require_relative "../../../test/support/telemetry"
require "hkdfguard/crypto_provider/managed"
require_relative "../../../test/support/fakes"

module ManagedTest
  M = HkdfGuard::CryptoProvider::Managed
  AES = HkdfGuard::Abstractions::AeadAlgorithm::AES_256_GCM
  CHACHA = HkdfGuard::Abstractions::AeadAlgorithm::CHACHA20_POLY1305

  # The stored form, enc::v<n>::<value>, without DefaultFormatProvider's checks: enough to test a
  # protector without the gem that owns the real one.
  class TestFormatProvider
    include HkdfGuard::Abstractions::EncryptedFormatProvider

    def format(key_version, value) = "enc::v#{key_version}::#{value}"

    def parse(encrypted)
      match = /\Aenc::v(\d+)::(.*)\z/m.match(encrypted)
      raise HkdfGuard::FormatError, "Not in the format." if match.nil?

      HkdfGuard::Abstractions::KeyTrackingValue.new(key_version: Integer(match[1]), value: match[2].b)
    end

    def max_decrypted_length(encrypted)
      HkdfGuard::Abstractions::AeadValue.max_plaintext_length(parse(encrypted).value.bytesize)
    end
  end

  def self.vector_dek = HkdfGuard::SecretBuffer.from([HkdfGuardTest.vectors.fetch("dek")].pack("H*"))
  def self.dek(byte = 7) = HkdfGuard::SecretBuffer.from((byte.chr * 32).b)
  def self.fixed_nonce(hex) = ->(_size) { [hex].pack("H*") }
end
