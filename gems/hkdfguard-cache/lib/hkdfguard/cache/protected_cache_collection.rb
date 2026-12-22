# frozen_string_literal: true

module HkdfGuard
  module Cache
    # Several read-only caches as one. #add registers a source and returns this collection, for
    # chaining (ProtectedCacheCollection.new.add(a).add(b)). A lookup asks each source in the order
    # added and returns the first that has the name. The collection holds no values of its own.
    #
    # A source that raises fails the lookup, even when a later source holds the name: a source that
    # couldn't answer can't say whether it holds the name, and answering from a later source could
    # return a value an earlier one overrides. Order sources so that can't cost availability: local
    # sources (ProtectedCache) before remote ones. A remote cache doesn't remember a name its store
    # lacks, so a remote source added first makes a network call for every local-only name on every
    # lookup - enough to be throttled, and then to fail every lookup.
    class ProtectedCacheCollection
      include Abstractions::ProtectedReadOnlyCache

      Telemetry = Diagnostics::Telemetry::CACHE
      private_constant :Telemetry

      def initialize
        @sources = [].freeze
        @lock = Mutex.new
      end

      # Registers source, asked after every source already added. Returns self.
      def add(source)
        raise ArgumentError, "A source is required." if source.nil?

        @lock.synchronize { @sources = (@sources + [source]).freeze }
        self
      end

      attr_reader :sources

      # The first source's text for name, or nil.
      def decrypt(name) = lookup(name) { |source| source.decrypt(name) }

      # The first source's bytes for name, as a SecretBuffer, or nil.
      def decrypt_bytes(name) = lookup(name) { |source| source.decrypt_bytes(name) }

      # The first source's bound for name, or nil.
      def max_decrypted_length(name) = first_answer { |source| source.max_decrypted_length(name) }

      private

      def lookup(name, &)
        Telemetry.in_span(Diagnostics::ActivityNames::Cache::DECRYPT) do |span|
          Telemetry.log_sensitive_operation(span, Diagnostics::ActivityNames::Cache::DECRYPT,
                                            Diagnostics::AttributeNames::NAME => name.to_s)
          first_answer(&)
        end
      end

      def first_answer
        answer = nil
        @sources.find { |source| !(answer = yield source).nil? }
        answer
      end
    end
  end
end
