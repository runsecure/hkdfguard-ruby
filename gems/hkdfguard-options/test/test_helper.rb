# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "hkdfguard/options"
require "hkdfguard/crypto_provider/managed"

module OptionsTest
  O = HkdfGuard::Options
  A = HkdfGuard::Abstractions

  # Records the key files a ring opens, handing out managed keys.
  class RecordingFactory
    include A::CryptoProviderFactory

    attr_reader :opened

    def initialize = @opened = []

    def open_key_file(service_name, path, algorithm)
      @opened << [service_name, path, algorithm]
      create_ephemeral(algorithm)
    end

    def create_ephemeral(algorithm)
      HkdfGuard::CryptoProvider::Managed::InMemoryCryptoProvider.send(:from_dek, algorithm, HkdfGuard::SecretBuffer.random(32))
    end
  end

  def valid_options
    O::HkdfGuardOptions.new(service_name: "com.example.orders",
                            key_files: [O::KeyFileOptions.new(version: 1, path: "/etc/hkdfguard/v1.key")],
                            ephemeral_keys: [2])
  end
end
