# frozen_string_literal: true

require_relative "../../../test/support/helper"
require_relative "../../../test/support/telemetry"
require "hkdfguard/cache"
require_relative "../../../test/support/fakes"
require_relative "../../../test/support/secrets"
require_relative "../../../test/support/trusted_folder"

module CacheTest
  C = HkdfGuard::Cache
  A = HkdfGuard::Abstractions
  S = HkdfGuardTest::Secrets
  Names = HkdfGuard::Diagnostics::ActivityNames::Cache

  # A read-only cache answering from a Hash of texts, recording what it was asked.
  class FakeSource
    include A::ProtectedReadOnlyCache

    attr_reader :asked

    def initialize(values = {}, error = nil)
      @values = values
      @error = error
      @asked = []
    end

    def decrypt(name) = answer(name, &:dup)
    def decrypt_bytes(name) = answer(name) { |text| HkdfGuard::SecretBuffer.from(text.b, keep_source: true) }
    def max_decrypted_length(name) = answer(name, &:bytesize)

    private

    def answer(name)
      @asked << name
      raise @error if @error

      text = @values[name]
      text && yield(text)
    end
  end
end
