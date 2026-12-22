# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # The native HkdfGuard library for this operating system: the only way any HkdfGuard gem calls
      # it. The library is loaded and verified on first use (see the platform loaders), and every
      # function is called through a pointer from that verified handle.
      #
      # Every call returns the native status (in a Result where there is output) rather than raising
      # for a native failure; the higher-level gems decide what each status means for them. Calls do
      # raise for an argument the native header calls invalid (a nil string, one containing NUL),
      # before any native call, and a CryptographicError when a successful call reports writing more
      # than the buffer it was given. A call whose function group the library lacks returns
      # NativeStatus::NOT_SUPPORTED without calling native code.
      #
      # Plaintext and secret outputs come back in SecretBuffers the caller owns and should wipe.
      module HkdfGuardNative
        AEAD_OVERHEAD = NativeBinding::AEAD_OVERHEAD
        AEAD_MAX_PLAINTEXT_LENGTH = NativeBinding::AEAD_MAX_PLAINTEXT_LENGTH
        SECRET_MAX_LENGTH = NativeBinding::SECRET_MAX_LENGTH
        SECRET_NAME_MAX_LENGTH = NativeBinding::SECRET_NAME_MAX_LENGTH
        SECRET_WRAPPED_MAX_LENGTH = NativeBinding::SECRET_WRAPPED_MAX_LENGTH
        WRAPPED_MAX_LENGTH = NativeBinding::WRAPPED_MAX_LENGTH
        HARDEN_REQUIRE_PROTECTED_SIGNATURE = 0x1

        class << self
          # HKDFGUARD_AEAD_VALUE_LEN(n): the characters in the base64 value of an n-byte plaintext.
          def aead_value_length(plaintext_length) = NativeBinding.aead_value_length(plaintext_length)

          # These forward to NativeBinding, which the unit tests cover with a fake native library; they
          # run in the native integration tests.
          # :nocov:

          # The function groups the loaded library exports (NativeCapabilities flags).
          def capabilities = binding.capabilities

          # The verified path the library was loaded from.
          def library_path = library.path

          # The library's version ("major.minor.patch"), or nil where the platform records none (Linux).
          def library_version = library.version

          def encrypt(...) = binding.encrypt(...)
          def decrypt(...) = binding.decrypt(...)
          def generate_and_wrap_dek(...) = binding.generate_and_wrap_dek(...)
          def encrypt_wrapped(...) = binding.encrypt_wrapped(...)
          def decrypt_wrapped(...) = binding.decrypt_wrapped(...)
          def release_wrapped_key(...) = binding.release_wrapped_key(...)
          def open_secret_file(...) = binding.open_secret_file(...)
          def unwrap_secret(...) = binding.unwrap_secret(...)

          # What status means, with this platform's own advice where it has one; nil for an unknown code.
          def describe(status) = StatusDescriptions.describe(status)

          def binding = LibraryHost.current[1]

          private

          def library = LibraryHost.current[0]
          # :nocov:
        end
      end
    end
  end
end
