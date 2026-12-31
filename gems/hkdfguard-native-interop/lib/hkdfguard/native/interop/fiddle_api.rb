# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Calls the native library through functions taken, once, from the handle its platform's loader
      # verified and opened: nothing is ever looked up by name through a library search, so nothing
      # but the verified image can answer a call. A function the library lacks leaves its group out
      # of capabilities, and is never called. Calls run without the interpreter lock: a TPM or
      # Secure Enclave operation takes tens to hundreds of milliseconds.
      class FiddleApi
        I = Fiddle::TYPE_INT
        P = Fiddle::TYPE_VOIDP
        U = -Fiddle::TYPE_INT

        # Every function, its group and its C signature, in group order.
        EXPORTS = {
          "hkdfguard_encrypt" => [NativeCapabilities::AEAD, [P, P, I, P, I, P, I, P, P]],
          "hkdfguard_decrypt" => [NativeCapabilities::AEAD, [P, P, I, P, I, P, I, P, P]],
          "hkdfguard_open_secret_file" => [NativeCapabilities::SECRETS, [P, P, P]],
          "hkdfguard_unwrap_secret" => [NativeCapabilities::SECRETS, [P, P, P, I, P, P]],
          "hkdfguard_harden_process_with_flags" => [NativeCapabilities::HARDENING, [U]],
          "hkdfguard_generate_and_wrap_dek" => [NativeCapabilities::WRAPPED, [P, P, P]],
          "hkdfguard_encrypt_wrapped" => [NativeCapabilities::WRAPPED, [P, P, I, I, P, I, P, I, P, P]],
          "hkdfguard_decrypt_wrapped" => [NativeCapabilities::WRAPPED, [P, P, I, I, P, I, P, I, P, P]],
          "hkdfguard_wrapped_key_release" => [NativeCapabilities::WRAPPED, [P, P, I]]
        }.freeze

        attr_reader :capabilities

        # The groups whose every function is among exported names: a group missing even one is left
        # out whole.
        def self.capabilities_of(exported)
          present = exported.to_a
          EXPORTS.values.map(&:first).uniq.sum do |group|
            names = EXPORTS.select { |_, (g, _)| g == group }.keys
            (names - present).empty? ? group : 0
          end
        end

        # Binds every function handle (a Fiddle::Handle) has.
        def self.from_handle(handle)
          from_addresses(EXPORTS.keys.to_h { |name| [name, address_of(handle, name)] }.compact)
        end

        def self.address_of(handle, name)
          address = handle.sym(name)
          address.zero? ? nil : address
        rescue Fiddle::DLError
          nil
        end
        private_class_method :address_of

        def self.from_addresses(addresses) = new(addresses)

        def initialize(addresses)
          @functions = addresses.to_h do |name, address|
            [name, Fiddle::Function.new(address, EXPORTS.fetch(name).last, Fiddle::TYPE_INT, name: name)]
          end
          @capabilities = self.class.capabilities_of(addresses.keys)
        end
        private_class_method :new

        def encrypt(*) = call("hkdfguard_encrypt", *)
        def decrypt(*) = call("hkdfguard_decrypt", *)
        def generate_and_wrap_dek(*) = call("hkdfguard_generate_and_wrap_dek", *)
        def encrypt_wrapped(*) = call("hkdfguard_encrypt_wrapped", *)
        def decrypt_wrapped(*) = call("hkdfguard_decrypt_wrapped", *)
        def wrapped_key_release(*) = call("hkdfguard_wrapped_key_release", *)
        def open_secret_file(*) = call("hkdfguard_open_secret_file", *)
        def unwrap_secret(*) = call("hkdfguard_unwrap_secret", *)
        def harden_process(flags) = call("hkdfguard_harden_process_with_flags", flags)

        private

        def call(name, *) = @functions.fetch(name).call(*)
      end
    end
  end
end
