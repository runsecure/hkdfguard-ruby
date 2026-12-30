# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # A managed ephemeral key: a random 32-byte DEK in memory Ruby's collector never moves, with no
      # KEK and no refresh, used with one AeadAlgorithm. It counts its encryptions (encrypt raises
      # EncryptionLimitReachedError past the budget) and wipes the DEK - and K_chacha - on close.
      #
      # It is protected only by the process's memory: anything that can read that memory can read
      # the DEK. Where that matters, use native ephemeral keys (EphemeralKeyStorage::NATIVE). Thread-safe.
      class InMemoryCryptoProvider
        include Abstractions::CryptoProvider

        attr_reader :algorithm

        # A provider over a fresh random DEK, for algorithm.
        def self.create(algorithm, logger: nil)
          new(algorithm, SecretBuffer.random(AeadSession::KEY_LENGTH), EncryptionBudget.new, logger: logger)
        end

        # Tests and the compatibility corpus only: a provider over a given DEK (a SecretBuffer it
        # takes), as a key file's provider would be, so a test can read what a pipeline protector
        # wrote. Private, as PipelineDataProtector.with_dek is: a caller-chosen DEK or nonce source
        # is never part of the public API.
        def self.from_dek(algorithm, dek, budget: EncryptionBudget.new, nonce_source: AeadSession::RANDOM_NONCE)
          new(algorithm, dek, budget, nonce_source: nonce_source)
        end
        private_class_method :from_dek

        def initialize(algorithm, dek, budget, logger: nil, nonce_source: AeadSession::RANDOM_NONCE)
          @algorithm = Abstractions::AeadAlgorithm.coerce(algorithm)
          @budget = budget
          @session = AeadSession.send(:create, @algorithm, dek, budget, logger: logger, nonce_source: nonce_source)
        end
        private_class_method :new

        # Encryptions performed under this key so far.
        def encryption_count = @budget.count

        # The value form of plaintext (wiped) with aad. Raises ObjectDisposedError once closed (the
        # plaintext still wiped), EncryptionLimitReachedError at the budget's limit.
        def encrypt(plaintext, aad = "")
          Plaintext.consume(plaintext) do |bytes|
            session = @session
            value = session && AeadValueCodec.seal(session, bytes, aad.b)
            raise ObjectDisposedError, "#{self.class.name} has been closed." if value.nil?

            value
          end
        end

        # The plaintext in value as a new SecretBuffer. Raises ArgumentError when value isn't
        # canonical, AuthenticationTagMismatchError when it doesn't authenticate.
        def decrypt(value, aad = "")
          session = @session
          plaintext = session && AeadValueCodec.open(session, value.b, aad.b)
          raise ObjectDisposedError, "#{self.class.name} has been closed." if plaintext.nil?

          plaintext
        end

        # Wipes the DEK (and K_chacha). Safe to call more than once.
        def close
          session = @session
          @session = nil
          session&.close
          nil
        end

        def closed? = @session.nil?

        def inspect = "#<#{self.class.name} #{algorithm.name}#{' closed' if closed?}>"

        private

        # The session, for tests; nil once closed.
        attr_reader :session
      end
    end
  end
end
