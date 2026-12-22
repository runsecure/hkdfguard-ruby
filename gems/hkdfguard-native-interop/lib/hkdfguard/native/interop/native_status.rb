# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Every HKDFGUARD_OK / HKDFGUARD_ERR_* code, by the shared header's numbers, which every
      # platform's library uses number for number; plus NOT_SUPPORTED, the ports' own. Statuses are
      # plain Integers; NAMES maps each known one to its .NET name.
      module NativeStatus
        CODES = {
          Ok: 0,
          InvalidArgument: -1, BufferTooSmall: -2, ProviderUnavailable: -3, ProviderError: -4, CryptoError: -5,
          InternalError: -6,
          InvalidServiceName: -8, PolicyInvalid: -9,
          PayloadMalformed: -10, PayloadAuthFailed: -11, PayloadUnsupported: -12, PayloadVersionRefused: -13,
          KekFingerprintMismatch: -16, KekNotFound: -17, KekAccessDenied: -18, KekInvalid: -19,
          ProcessHardeningFailed: -20,
          FileNotFound: -32, FileAccessDenied: -33, FileIo: -34, FileTooShort: -35, FileTooLong: -36,
          FilePlaintextKey: -37, FileMalformed: -38, FileUntrusted: -39, FileOutsideRoots: -40,
          WinGroupInvalid: -64, LinuxGroupInvalid: -80,
          MacAccessControlCreationFailed: -96, MacKeyGenerationFailed: -97, MacKeychainWriteFailed: -98,
          MacKekVerificationFailed: -99, MacKeychainReadFailed: -100,
          SessionSuspended: -112, SessionLimitReached: -113, EncryptionLimitReached: -114, AlgorithmUnsupported: -115,
          CiphertextMalformed: -116, CiphertextAuthFailed: -117, MemoryProtectionFailed: -118,
          KeyRotationRequired: -119, PayloadExpired: -120,
          DeliveryUnsupported: -128, DeliveryKeyNotFound: -129, EnvelopeMalformed: -130, EnvelopeWrongService: -131,
          EnvelopeWrongDeliveryKey: -132, EnvelopeSignerUntrusted: -133, EnvelopeSignatureInvalid: -134,
          EnvelopeExpired: -135, EnvelopeReplayed: -136, EnvelopeAuthFailed: -137, SignedDeliveryRequired: -138,
          # The loaded library lacks the function group a call needs; returned without calling native code.
          NotSupported: -(2**31)
        }.freeze

        # Each code as a constant: NativeStatus::OK, NativeStatus::FILE_NOT_FOUND ...
        CODES.each { |name, code| const_set(name.to_s.gsub(/(?<=[a-z0-9])(?=[A-Z])/, "_").upcase, code) }

        NAMES = CODES.invert.transform_values(&:to_s).freeze

        module_function

        # The .NET name of status ("FileNotFound"), or its number for an unknown code.
        def name(status) = NAMES.fetch(status) { status.to_s }
      end

      # The function groups the loaded library exports, as bit flags. A group is present only when
      # every function in it is.
      module NativeCapabilities
        NONE = 0
        # hkdfguard_encrypt and hkdfguard_decrypt.
        AEAD = 1
        # hkdfguard_open_secret_file and hkdfguard_unwrap_secret: Linux only.
        SECRETS = 2
        # hkdfguard_harden_process_with_flags.
        HARDENING = 4
        # hkdfguard_generate_and_wrap_dek, _encrypt_wrapped, _decrypt_wrapped, _wrapped_key_release.
        WRAPPED = 8

        module_function

        def include?(capabilities, group) = capabilities.allbits?(group)
      end
    end
  end
end
