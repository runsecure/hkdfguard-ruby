# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # What a status means, for error messages. The meanings are shared by every platform; each
      # platform adds what to do about some codes there, and falls back to the shared text otherwise.
      # The texts are the .NET port's, word for word.
      module StatusDescriptions
        COMMON = {
          InvalidArgument: "invalid argument: a null pointer, a bad length, a negative buffer capacity, an overlapping output, or a bad path",
          BufferTooSmall: "the output buffer is too small for the result",
          ProviderUnavailable: "no key storage provider could be used at all",
          ProviderError: "the KEK provider or key could not be opened or created",
          CryptoError: "a cryptographic operation failed for a reason other than authentication",
          InternalError: "an unexpected internal failure in the native library",
          InvalidServiceName: "the service name is null, empty, too long, or has a character other than an ASCII letter, digit or '.'",
          PolicyInvalid: "the machine's HkdfGuard policy is invalid",
          PayloadMalformed: "the wrapped payload is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again",
          PayloadAuthFailed: "authentication failed: the wrapped payload was altered, or wrapped for another service or secret name",
          PayloadUnsupported: "the wrapped payload's version or suite is not one this native library understands",
          PayloadVersionRefused: "the wrapped payload's version is one this native library understands, but this host's policy does not use",
          KekFingerprintMismatch: "the payload was wrapped under a different KEK than this service's current one",
          KekNotFound: "no KEK is provisioned for this service; run hkdfguard provision",
          KekAccessDenied: "the KEK exists, but this account is not authorized to use it",
          KekInvalid: "the existing KEK is unusable as found",
          ProcessHardeningFailed: "process hardening failed",
          FileNotFound: "the file, or a folder in its path, does not exist",
          FileAccessDenied: "this account may not read the file",
          FileIo: "the file is not a regular file, is in use by a writer, or could not be read",
          FileTooShort: "the file is shorter than a wrapped key; one written by an hkdfguard build before 0.9.4's payload change (8 bytes shorter) must be wrapped again",
          FileTooLong: "the file is longer than a wrapped key",
          FilePlaintextKey: "the key file holds what looks like an UNWRAPPED key (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64): treat it as a key exposure",
          FileMalformed: "the file is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again",
          FileUntrusted: "the file's path is not trusted: a file or folder another account could replace",
          FileOutsideRoots: "the file is not beneath a folder the native policy allows key files in, so it was not opened; move it beneath one, or add its folder to the policy",
          WinGroupInvalid: "an HKLM\\Software\\Policies\\HkdfGuard\\KeyUseGroups or DeployerGroups entry is unresolvable, not a group, not host-local, or over-broad",
          LinuxGroupInvalid: "a deployer group (deployer_groups in the policy, or hkdfguard-deployers) doesn't exist, is over-broad, or can't be looked up; every key-file read fails until it is fixed",
          MacAccessControlCreationFailed: "the access policy for a new KEK could not be created",
          MacKeyGenerationFailed: "the Secure Enclave refused to generate a key",
          MacKeychainWriteFailed: "the new KEK could not be stored in the keychain",
          MacKekVerificationFailed: "the new KEK could not be reloaded after it was stored",
          MacKeychainReadFailed: "the keychain could not be read",
          SessionSuspended: "key access is suspended: the key's refreshes have failed and its cached keys were wiped; retry later, and see the native audit log",
          SessionLimitReached: "this process already holds the policy's maximum number of sessions (max_sessions for key files, max_wrapped_sessions for wrapped keys)",
          EncryptionLimitReached: "this key has reached its encryption limit in this process and must be rotated; decryption still works",
          AlgorithmUnsupported: "the algorithm is not one this native library build supports",
          CiphertextMalformed: "the value is not strict, padded, standard base64, or is too short to hold a nonce and tag",
          CiphertextAuthFailed: "authentication failed: the value was altered or truncated, its AAD differs, or it was encrypted under another algorithm or key",
          MemoryProtectionFailed: "key memory could not be locked or isolated, and the policy requires it (require_locked_memory, use_secretmem)",
          KeyRotationRequired: "the key is older than the policy's encrypt_max_age_seconds: encrypt with a new key; decryption still works",
          PayloadExpired: "the key is older than the policy's max_age_seconds, or is dated in the future while an age limit is set, and can't be used",
          DeliveryUnsupported: "this build cannot do envelope delivery",
          DeliveryKeyNotFound: "the service has no delivery key",
          EnvelopeMalformed: "not an envelope this version understands",
          EnvelopeWrongService: "the envelope was sealed for another service",
          EnvelopeWrongDeliveryKey: "the envelope was sealed to a key that is not this service's current or previous delivery key",
          EnvelopeSignerUntrusted: "the envelope's signer is not pinned for this service",
          EnvelopeSignatureInvalid: "the envelope's signature does not verify",
          EnvelopeExpired: "the envelope is expired, not yet valid, or has a lifetime longer than the policy allows",
          EnvelopeReplayed: "the envelope was already accepted, or is older than one already accepted",
          EnvelopeAuthFailed: "the delivered key failed authentication after decapsulation",
          SignedDeliveryRequired: "a plaintext key was refused by the policy's require_signed_delivery",
          NotSupported: "the installed native library lacks the functions this call needs: it is older than 0.9.4, or broken; install 0.9.4 or later (protected-secret files are Linux only)"
        }.transform_keys { |name| NativeStatus::CODES.fetch(name) }.freeze

        LINUX = {
          ProviderUnavailable: "no KEK provider could be reached: no usable TPM, PKCS#11 token or external secret under /etc/hkdfguard/policy.toml",
          ProviderError: "a KEK provider was reached but failed (policy file, secret file permissions, TPM or token error); the native library's log names the reason",
          PolicyInvalid: "/etc/hkdfguard/policy.toml can't be used: unparsable, an invalid or contradictory setting, insecure ownership or permissions, or a provider this build lacks",
          KekFingerprintMismatch: "the payload was wrapped under a different KEK than this service's current one: another service, or the KEK or TPM derivation secret has changed",
          ProcessHardeningFailed: "process hardening failed: core dumps or ptrace access could not be disabled",
          FileOutsideRoots: "the file is not beneath a folder the native policy allows key files in ([key_files] roots; by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys), so it was not opened; move it there, or list its folder in the policy"
        }.transform_keys { |name| NativeStatus::CODES.fetch(name) }.freeze

        WINDOWS = {
          ProviderUnavailable: "payload version 2 is unavailable on this host: the TPM can't be used for it and KeyStoragePolicy, or an existing TPM KEK, rules out the software key store (event 2008 names the reason); set HKLM\\Software\\Policies\\HkdfGuard\\ClassicalMode to 1 to keep using version 1",
          ProviderError: "the KEK's key storage provider (Platform Crypto Provider or Software KSP) could not open or create the key",
          PolicyInvalid: "a machine policy value under HKLM\\Software\\Policies\\HkdfGuard is invalid",
          PayloadVersionRefused: "the wrapped payload is the other payload version from the one HKLM\\Software\\Policies\\HkdfGuard\\ClassicalMode selects (absent or 0: version 2; 1: version 1); a host unwraps only its own version",
          KekNotFound: "no KEK is provisioned for this service; run hkdfguard provision from an elevated prompt",
          KekAccessDenied: "the KEK exists, but this account is not authorized to use it (or, for a new KEK, the process is not elevated); add it to the HkdfGuardUsers group or a KeyUseGroups group",
          KekInvalid: "the existing KEK's ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal",
          ProcessHardeningFailed: "process hardening failed: the crash-report heap exclusion or the process and thread access lists could not be set, or (with RequireProtectedSignature) the process could not be closed to its own user",
          FileUntrusted: "the file's path is not trusted: it passes through a link, junction or other reparse point, spells a folder with its 8.3 short name, or is not on a local fixed drive; or the file or a folder above it is owned by, or lets another account change, replace or (below the drive root) create entries in it - only SYSTEM, Administrators, TrustedInstaller and, by SecurityModel, a direct member of a deployer group (production) or this account (developer) may; or, under the production model, the file inherits its ACL instead of carrying its own protected one, as wrap writes it",
          FileOutsideRoots: "the file is not beneath a folder the native policy allows key files in (KeyRootPaths under HKLM\\Software\\Policies\\HkdfGuard; by default %SystemDrive%\\HkdfGuardKeys), so it was not opened; move it there, or list its folder in the policy",
          SessionLimitReached: "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)",
          AlgorithmUnsupported: "the algorithm is not one this native library can use here: ChaCha20-Poly1305 needs CNG's ChaCha20-Poly1305 provider, which Windows 10 lacks",
          MemoryProtectionFailed: "key memory could not be locked or put in a VBS enclave, and the policy requires it (SessionRequireLockedMemory, SessionUseVbsEnclave)",
          KeyRotationRequired: "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works",
          PayloadExpired: "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used"
        }.transform_keys { |name| NativeStatus::CODES.fetch(name) }.freeze

        MAC_OS = {
          ProviderUnavailable: "this Mac has no Secure Enclave",
          PayloadAuthFailed: "authentication failed: the payload was altered, or wrapped for another service or secret name under this KEK",
          PayloadUnsupported: "the wrapped payload's suite is one this native library doesn't implement, or one this Mac's policy refuses (RequirePostQuantum refuses a P-256 payload); check the KEK suite settings in the HkdfGuard policy",
          KekNotFound: "no KEK is provisioned for this service in this keychain mode; run hkdfguard provision",
          KekAccessDenied: "the keychain denied access: it is locked, there is no session to prompt in, or this process isn't allowed",
          KekInvalid: "the keychain item for this service can't be reconstructed into a key",
          ProcessHardeningFailed: "process hardening failed: core dumps or debugger attachment could not be denied, or (with RequireProtectedSignature) the host executable's code signature still allows it - it needs the Hardened Runtime, without get-task-allow or DYLD_* entitlements",
          FileOutsideRoots: "the file is not beneath a folder the native policy allows key files in (KeyFileRoots; by default /Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard when no policy is installed), so it was not opened; move it there, or list its folder in the policy",
          SessionLimitReached: "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)",
          MemoryProtectionFailed: "key memory could not be locked, and the policy requires it (SessionRequireLockedMemory)",
          KeyRotationRequired: "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works",
          PayloadExpired: "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used"
        }.transform_keys { |name| NativeStatus::CODES.fetch(name) }.freeze

        BY_PLATFORM = { windows: WINDOWS, linux: LINUX, mac_os: MAC_OS }.freeze

        module_function

        # What status means on platform (:windows, :linux, :mac_os; the current one by default),
        # or nil for an unknown code.
        def describe(status, platform = Platform.current)
          BY_PLATFORM.fetch(platform, {})[status] || COMMON[status]
        end
      end

      # The operating system this process runs on, as the loaders and descriptions name it.
      module Platform
        module_function

        def current(host_os = RbConfig::CONFIG["host_os"])
          case host_os
          when /mswin|mingw|cygwin/ then :windows
          when /darwin/ then :mac_os
          when /linux/ then :linux
          else :other
          end
        end
      end
    end
  end
end
