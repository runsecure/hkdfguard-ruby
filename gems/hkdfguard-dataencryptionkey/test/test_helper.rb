# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "minitest/mock"
require_relative "../../../test/support/telemetry"
require "hkdfguard/data_encryption_key"
require "hkdfguard/crypto_provider/managed"
require_relative "../../../test/support/fakes"

module DekTest
  D = HkdfGuard::DataEncryptionKey
  M = HkdfGuard::CryptoProvider::Managed
  AES = HkdfGuard::Abstractions::AeadAlgorithm::AES_256_GCM
  CHACHA = HkdfGuard::Abstractions::AeadAlgorithm::CHACHA20_POLY1305

  # A factory of managed keys that records every call, and can be told to fail.
  class RecordingFactory
    include HkdfGuard::Abstractions::CryptoProviderFactory

    attr_reader :calls, :providers
    attr_accessor :fail_on, :budget

    def initialize
      @calls = []
      @providers = []
      @fail_on = nil
      @budget = nil
    end

    def open_key_file(service_name, path, algorithm)
      record(:open_key_file, service_name, path, algorithm)
      provider(algorithm)
    end

    def create_native_ephemeral(service_name, algorithm)
      record(:create_native_ephemeral, service_name, algorithm)
      provider(algorithm)
    end

    def create_ephemeral(algorithm)
      record(:create_ephemeral, algorithm)
      provider(algorithm)
    end

    private

    def record(*call)
      @calls << call
      raise HkdfGuard::CryptographicError, "#{call.first} failed" if fail_on&.call(@calls.size, call)
    end

    def provider(algorithm)
      M::InMemoryCryptoProvider.send(:from_dek, algorithm, HkdfGuard::SecretBuffer.random(32),
                                     budget: budget&.call || M::EncryptionBudget.new)
                               .tap { |provider| @providers << provider }
    end
  end

  # A key whose close raises, to see a ring close everything anyway.
  class FailingCloseKey < HkdfGuardTest::FakeKey
    def close
      super
      raise HkdfGuard::CryptographicError, "close failed"
    end
  end

  def self.key(algorithm = AES, budget: M::EncryptionBudget.new)
    D::DataEncryptionKey.new(M::InMemoryCryptoProvider.send(:from_dek, algorithm, HkdfGuard::SecretBuffer.random(32),
                                                            budget: budget))
  end

  def self.builder(factory = RecordingFactory.new)
    D::KeyRingBuilder.new.with_crypto_provider_factory(factory)
  end

  # Waits up to a second for the block to be true.
  def self.eventually
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1
    sleep 0.005 until yield || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    yield
  end
end
