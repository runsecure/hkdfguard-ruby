# frozen_string_literal: true

require_relative "test_helper"
require_relative "../../../test/support/native_environment"
require_relative "../../../test/support/trusted_folder"
require "hkdfguard/data_encryption_key"

# The runtime end to end against the installed native library and a provisioned service: key files
# delivered as a pipeline delivers them, native ephemeral keys, and values written by .NET. Skipped,
# never passed, where the library or service isn't there.
class NativeIntegrationTest < Minitest::Test
  include NativeTest
  include HkdfGuardTest::NativeIntegration

  Host = HkdfGuardTest::NativeHost
  D = HkdfGuard::DataEncryptionKey
  M = HkdfGuard::CryptoProvider::Managed

  def setup
    super
    @factory = N::NativeCryptoProviderFactory.new
  end

  def need_key_directory = (skip(Host.key_directory_skip_reason) unless Host.key_directory)

  def ring
    D::KeyRingBuilder.new.with_service_name(@service).with_crypto_provider_factory(@factory)
  end

  def test_the_shared_vectors_dek_decrypts_every_vector_under_both_algorithms
    need_key_directory
    vectors = HkdfGuardTest.vectors
    dek = HkdfGuardTest.hex(vectors.fetch("dek"))
    keys = [AES, CHACHA].to_h { |alg| [alg.value, @factory.open_key_file(@service, Host.wrap_dek(@service, dek), alg)] }

    vectors.fetch("valid").each do |vector|
      plaintext = keys.fetch(vector["algorithm"]).decrypt(vector["value"], HkdfGuardTest.hex(vector["aad"]))

      assert_equal HkdfGuardTest.hex(vector["plaintext"]), plaintext.read, vector["id"]
      plaintext.close
    end
    vectors.fetch("invalid").each do |vector|
      key = keys[vector["algorithm"]] or next # an unknown algorithm is refused when a key is made
      decrypt = -> { key.decrypt(vector["value"], HkdfGuardTest.hex(vector["aad"])) }
      if vector["expect"] == "CIPHERTEXT_AUTH_FAILED"
        assert_raises(HkdfGuard::AuthenticationTagMismatchError, vector["id"], &decrypt)
      else
        error = assert_raises(ArgumentError, HkdfGuard::CryptographicError, vector["id"], &decrypt)
        refute_kind_of HkdfGuard::AuthenticationTagMismatchError, error, vector["id"]
      end
    end
  ensure
    keys&.each_value(&:close)
  end

  def test_values_dotnet_wrote_read_back_through_a_native_key_file
    need_key_directory
    corpus = HkdfGuardTest.corpus
    path = Host.wrap_dek(@service, corpus.fetch("dek").unpack1("m0"))
    entries = corpus.fetch("entries").group_by { |entry| entry.fetch("kind") }
    expected = ->(entry) { entry["plaintext"] || entry.fetch("plaintextBase64").unpack1("m0").force_encoding("UTF-8") }

    ring.with_key_file(1, path, corpus.fetch("algorithm")).build do |keys|
      entries.fetch("protector").each do |entry|
        assert_equal expected.call(entry), keys.create_protector(entry.fetch("name")).decrypt(entry.fetch("value"))
      end
    end
    provider = @factory.open_key_file(@service, path, corpus.fetch("algorithm"))
    entries.fetch("pipeline").each do |entry|
      value = entry.fetch("value").delete_prefix("enc::v#{entry.fetch('keyVersion')}::")
      plaintext = provider.decrypt(value, entry.fetch("aad").unpack1("m0"))

      assert_equal expected.call(entry).b, plaintext.read, entry.fetch("name")
      plaintext.close
    end

    assert_equal [10, 15], [entries.fetch("protector").size, entries.fetch("pipeline").size]
  end

  def test_a_pipeline_protectors_values_read_back_through_the_key_file_it_delivers
    need_key_directory
    [AES, CHACHA].each do |algorithm|
      pipeline = M::PipelineDataProtector.new(D::DefaultFormatProvider.new, 7, algorithm)
      value = pipeline.encrypt(+"Server=db;Password=pässword", "ConnectionStrings:Orders")
      path = Host.wrap(@service) { |stdin| pipeline.write_dek(stdin) }
      pipeline.close

      provider = @factory.open_key_file(@service, path, algorithm)
      aad = HkdfGuard::Abstractions::ProtectedConfigurationPurpose.aad_for("ConnectionStrings:Orders")
      plaintext = provider.decrypt(value.delete_prefix("enc::v7::"), aad)

      assert_equal "Server=db;Password=pässword".b, plaintext.read, algorithm.name
      plaintext.close
    end
  end

  def test_a_key_file_round_trips_and_refuses_altered_values
    need_key_directory
    provider = @factory.open_key_file(@service, Host.new_key_file(@service), AES)
    value = provider.encrypt(+"hello", "aad")

    assert_equal "hello", provider.decrypt(value, "aad").read
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { provider.decrypt(value, "other") }
    flipped = value.dup.tap { _1[20] = _1[20] == "A" ? "B" : "A" }
    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { provider.decrypt(flipped, "aad") }
  end

  def test_missing_and_untrusted_key_files_are_refused
    need_key_directory
    missing = Host.new_path
    assert_raises(HkdfGuard::FileNotFoundError) { @factory.open_key_file(@service, missing, AES) }

    loose = Host.new_key_file(@service)
    HkdfGuardTest::TrustedFolder.allow_others_to_write(loose)
    assert_raises(HkdfGuard::UnauthorizedAccessError) { @factory.open_key_file(@service, loose, AES) }

    Dir.mktmpdir do |outside|
      path = File.join(File.realpath(outside), "outside.key")
      File.binwrite(path, File.binread(Host.new_key_file(@service)))
      File.chmod(0o600, path)
      assert_raises(HkdfGuard::UnauthorizedAccessError) { @factory.open_key_file(@service, path, AES) }
    end
  end

  def test_a_ring_of_native_ephemeral_keys_round_trips_under_each_algorithm
    [AES, CHACHA].each do |algorithm|
      ring.with_ephemeral_key_storage(:native).with_algorithm(algorithm).with_ephemeral_key(1).build do |keys|
        protector = keys.create_protector("orders")

        assert_equal "native #{algorithm.name}", protector.decrypt(protector.encrypt("native #{algorithm.name}"))
        assert_predicate keys.current.last.instance_variable_get(:@provider), :wrapped?
      end
    end
  end

  def test_two_native_ephemeral_keys_dont_read_each_others_values
    first = @factory.create_native_ephemeral(@service, AES)
    second = @factory.create_native_ephemeral(@service, AES)
    value = first.encrypt(+"mine", "aad")

    assert_raises(HkdfGuard::AuthenticationTagMismatchError) { second.decrypt(value, "aad") }
    first.close

    assert_predicate first, :payload_released?
  ensure
    second&.close
  end

  def test_a_service_with_no_kek_fails_the_build
    builder = D::KeyRingBuilder.new.with_service_name(HkdfGuardTest::NativeEnvironment::UNPROVISIONED_SERVICE)
                               .with_crypto_provider_factory(@factory).with_ephemeral_key_storage(:native)
                               .with_ephemeral_key(1)
    error = assert_raises(HkdfGuard::CryptographicError) { builder.build }
    assert_match(/no KEK is provisioned/, error.message)
  end
end
