# frozen_string_literal: true

require_relative "../../../test/support/helper"
require_relative "../../../test/support/telemetry"
require "hkdfguard/cache"
require_relative "../../../test/support/fakes"
require_relative "../../../test/support/secrets"
require_relative "../../../test/support/trusted_folder"
require_relative "../../../test/support/fake_store"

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

  # A RemoteSecretCache over an in-memory Hash, matched as matching says. Names are valid unless
  # empty or holding a ':'. Every fetch is recorded, and on_fetch can replace one.
  class FakeRemoteSecretCache < HkdfGuard::Cache::RemoteSecretCache
    attr_accessor :on_fetch, :default_key_to_read

    def initialize(key_ring, matching = HkdfGuard::Cache::SecretNameMatching::EXACT, **options)
      super
      @exact = matching == HkdfGuard::Cache::SecretNameMatching::EXACT
      @secrets = {}
      @fetches = []
      @fetch_lock = Mutex.new
    end

    def fetches = @fetch_lock.synchronize { @fetches.dup }

    def set(name, value) = @secrets[lookup(name)] = value

    protected

    def default_key = @default_key_to_read

    def valid_name?(name) = !name.empty? && !name.include?(":")

    def fetch(name, sink)
      @fetch_lock.synchronize { @fetches << name }
      return @on_fetch.call(name, sink) if @on_fetch

      secret = @secrets[lookup(name)]
      sink.set_text(secret.dup) if secret
    end

    private

    def lookup(name) = @exact ? name : name.upcase(:ascii)
  end

  # A monotonic clock the test moves by hand.
  class ManualClock
    attr_reader :now

    def initialize = @now = 1000.0
    def advance(seconds) = @now += seconds
    def to_proc = -> { @now }
  end

  def remote(matching = C::SecretNameMatching::EXACT, ring: HkdfGuardTest::FakeKeyRing.new, **)
    FakeRemoteSecretCache.new(ring, matching, **)
  end
end
