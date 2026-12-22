# frozen_string_literal: true

require_relative "test_helper"

class FiddleApiTest < Minitest::Test
  include InteropTest

  ALL = I::FiddleApi::EXPORTS.keys

  def test_a_group_counts_only_when_every_function_in_it_is_exported
    assert_equal 15, I::FiddleApi.capabilities_of(ALL)
    assert_equal C::NONE, I::FiddleApi.capabilities_of([])
    assert_equal C::AEAD | C::HARDENING | C::WRAPPED,
                 I::FiddleApi.capabilities_of(ALL - ["hkdfguard_open_secret_file"])
    assert_equal C::AEAD | C::SECRETS | C::HARDENING,
                 I::FiddleApi.capabilities_of(ALL - ["hkdfguard_encrypt_wrapped"])
    assert_equal C::AEAD, I::FiddleApi.capabilities_of(%w[hkdfguard_encrypt hkdfguard_decrypt hkdfguard_wrap_dek])
  end

  # A handle as Fiddle::Handle answers: an address, or DLError for a missing symbol.
  class FakeHandle
    def initialize(addresses) = @addresses = addresses

    def sym(name)
      @addresses.fetch(name) { raise Fiddle::DLError, "unknown symbol \"#{name}\"" }
    end
  end

  def test_from_handle_binds_the_exports_the_handle_has
    library = FakeLibrary.new
    addresses = library.api.instance_variable_get(:@functions).transform_values(&:to_i)
    handle = FakeHandle.new(addresses.slice("hkdfguard_encrypt", "hkdfguard_decrypt")
                                     .merge("hkdfguard_harden_process_with_flags" => 0))

    api = I::FiddleApi.from_handle(handle)

    assert_equal C::AEAD, api.capabilities
    assert_equal S::OK, I::NativeBinding.new(api).decrypt("s", "/k", 1, "", "V" * 40).status
  end

  def test_a_real_handle_without_the_library_binds_nothing
    api = I::FiddleApi.from_handle(Fiddle::Handle.new(nil))

    assert_equal C::NONE, api.capabilities
  end

  def test_it_is_built_only_from_a_handle_or_addresses
    assert_raises(NoMethodError) { I::FiddleApi.new({}) }
  end
end
