# Release notes

## 0.9.4 (pre-release)

The first release of HkdfGuard for Ruby: nineteen gems porting every hkdfguard-dotnet 0.9.4 library
except the secrets pipeline (`HkdfGuard.Pipeline.*`) and dependency injection, which a Rails
initializer replaces ([how-to](how-to/configure-a-rails-application.md)). Values written by any 0.9.4 port decrypt here,
and the other way round.

On a host, the native HkdfGuard library does the encryption and decryption under a key file's DEK:
Ruby hands the library a service name and a key file's path, never reads the key file, and never
holds the DEK. Each key uses AES-256-GCM or ChaCha20-Poly1305.

### Requirements

- **Ruby 3.3 or later, linked against OpenSSL 3.** The macOS system Ruby (2.6, LibreSSL) isn't
  supported. Use rbenv, asdf, Homebrew or your distribution's Ruby.
- **The native library 0.9.4 or later** on every host that opens key files: macOS (Apple silicon,
  13 or later), Linux and Windows. The loaders refuse anything older.
- **Key files beneath a key file root**, as the native library's policy requires: on macOS
  `/Library/Application Support/HkdfGuard/keys`, on Linux `/etc/hkdfguard/keys` or
  `/var/lib/hkdfguard/keys`, and on Windows `%SystemDrive%\HkdfGuardKeys`, unless the policy names
  others.
- **On Windows, room for the keys' locked memory.** The library locks 28 KiB of RAM for each open
  key file or native ephemeral key, and Windows' default working set fits about six. A process
  that holds more than two or three keys at once calls
  `HkdfGuard::Native::Interop::SessionMemory.reserve(sessions)` (`hkdfguard-native-interop`) once at
  startup; otherwise the key past what fits fails with `HkdfGuard::CryptographicError` (status -118,
  `MemoryProtectionFailed`). See the README, "Locked session memory on Windows".

### Gems

`hkdfguard` installs the core: `hkdfguard-diagnostics`, `-abstractions`, `-cryptoprovider-managed`,
`-dataencryptionkey`, `-native-interop` and `-native`. Add the others as needed:

- `hkdfguard-securefile`: `TrustedFile` and `KeyFileTrust`.
- `hkdfguard-cache`, `-cache-jsonsecretsfile`: protected caches, file-per-secret and JSON secrets files.
- `hkdfguard-encryptedconfiguration`: `ProtectedConfiguration` over a Hash, `ENV` or YAML.
- `hkdfguard-options`, `-options-certificate`: settings read from configuration, validated; certificates
  from PKCS#12 and PEM files or a Linux OpenSSL provider (`tpm2`, `pkcs11`).
- `hkdfguard-integration-hashicorpvault`, `-cache-hashicorpvault`: a Vault client and a KV cache.
- `hkdfguard-cache-awssecretsmanager`, `-cache-azurekeyvault`, `-cache-googlesecretmanager`: caches
  over the cloud secret stores.
- `hkdfguard-integration-configurationresolver`: `${name}` templates resolved from the caches.

### Known limitations

- The Windows system calls (the native library loader's and `TrustedFile`'s) haven't yet run on
  Windows; their decision logic is tested on every OS.
- `CertificateOptionsLoader` doesn't read the Windows certificate store or the macOS keychain itself;
  pass a `store_reader`, or use a PKCS#12 file.
- The real-store tests of the cloud caches haven't run against AWS, Azure or Google yet.
- Ruby isn't yet a driver in `hkdfguard-interop-tests`; the formats are checked against the .NET
  corpus and AEAD vectors instead.
- What Ruby can't promise about copies of secrets is in the README, under "What Ruby can't promise".
