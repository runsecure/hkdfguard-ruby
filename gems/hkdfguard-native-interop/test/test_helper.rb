# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "hkdfguard/native/interop"

module InteropTest
  I = HkdfGuard::Native::Interop
  S = I::NativeStatus
  C = I::NativeCapabilities

  # A native library made of Fiddle closures: real C function pointers, called through FiddleApi
  # exactly as the loaded library's are, so every pointer and length crosses a real C boundary.
  # Each function runs the handler given for it (by short name: :encrypt, :harden_process ...),
  # which gets Ruby's view of the C arguments and returns the status.
  class FakeLibrary
    SHORT_NAMES = I::FiddleApi::EXPORTS.keys.to_h do |name|
      short = name.delete_prefix("hkdfguard_")
      short = "harden_process" if short == "harden_process_with_flags"
      [name, short.to_sym]
    end.freeze

    attr_reader :calls

    def initialize(exported: I::FiddleApi::EXPORTS.keys, **handlers)
      @calls = []
      @closures = exported.to_h do |name|
        short = SHORT_NAMES.fetch(name)
        handler = handlers.fetch(short) { ->(*) { S::OK } }
        types = I::FiddleApi::EXPORTS.fetch(name).last
        [name, Fiddle::Closure::BlockCaller.new(Fiddle::TYPE_INT, types) do |*args|
          @calls << [short, args]
          handler.call(*args)
        end]
      end
    end

    def api = I::FiddleApi.from_addresses(@closures.transform_values(&:to_i))
    def native_binding = I::NativeBinding.new(api)
    def called?(short) = @calls.any? { |(name, _)| name == short }
  end

  # Helpers for a fake native function's body.
  module CArgs
    module_function

    def string(pointer) = pointer.to_s.force_encoding(Encoding::UTF_8)
    def bytes(pointer, length) = length.zero? ? "".b : pointer[0, length]
    def capacity(length_pointer) = length_pointer[0, 4].unpack1("l")

    # Writes bytes to out and their count to the in/out length, as a native function does.
    def write(out, length_pointer, bytes, count: bytes.bytesize)
      out[0, bytes.bytesize] = bytes unless bytes.empty?
      length_pointer[0, 4] = [count].pack("l")
      S::OK
    end
  end
end
