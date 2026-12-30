# frozen_string_literal: true

require "hkdfguard/data_encryption_key"
require "hkdfguard/crypto_provider/managed"

module HkdfGuardTest
  # Key rings of real managed keys, and values encrypted the way a pipeline writes them.
  module Secrets
    D = HkdfGuard::DataEncryptionKey
    M = HkdfGuard::CryptoProvider::Managed
    A = HkdfGuard::Abstractions

    module_function

    # A KeyRing in the default format holding a fresh managed key at each version.
    def ring(versions = [1], algorithm = A::AeadAlgorithm::AES_256_GCM)
      D::KeyRing.new.tap do |ring|
        versions.each { |version| ring.add(version, key(algorithm)) }
      end
    end

    # A ring over one fresh key at version 1 whose rotations and retirements a test drives with
    # rotate: retention is 0, so a rotation retires every version already superseded, before it returns.
    def retiring_ring
      ring([1]).tap do |ring|
        ring.send(:configure_ephemeral_key_creation, ->(algorithm) { key(algorithm) }, nil)
        ring.send(:configure_ephemeral_key_retention, 0, [1])
      end
    end

    # One scheduled rotation, as the ring's timer runs it.
    def rotate(ring) = ring.send(:rotate_ephemeral_key)

    def key(algorithm = A::AeadAlgorithm::AES_256_GCM, dek = HkdfGuard::SecretBuffer.random(32))
      D::DataEncryptionKey.new(M::InMemoryCryptoProvider.send(:from_dek, algorithm, dek))
    end

    # The stored form of plaintext under the ring's key at version (its current one by default),
    # bound to name - exactly what PipelineDataProtector#encrypt(plaintext, name) writes.
    def protect(ring, name, plaintext, version = ring.current_version, format: D::DefaultFormatProvider.new)
      value = ring.get(version).encrypt(plaintext.dup, A::ProtectedConfigurationPurpose.aad_for(name))
      format.format(version, value)
    end

    # The .NET corpus' DEK as a key ring at version 42, where its pipeline values were written.
    def corpus_ring
      corpus = HkdfGuardTest.corpus
      dek = HkdfGuard::SecretBuffer.from(corpus.fetch("dek").unpack1("m0"))
      D::KeyRing.new.tap do |ring|
        ring.add(42, key(A::AeadAlgorithm.coerce(corpus.fetch("algorithm")), dek))
      end
    end

    # The corpus' pipeline entries, each with its expected plaintext.
    def corpus_pipeline_entries
      HkdfGuardTest.corpus.fetch("entries").select { |entry| entry.fetch("kind") == "pipeline" }.map do |entry|
        plaintext = entry["plaintext"] || entry.fetch("plaintextBase64").unpack1("m0").force_encoding("UTF-8")
        [entry.fetch("name"), entry.fetch("value"), plaintext]
      end
    end
  end
end
