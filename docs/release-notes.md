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
- **Third-party gems within a major version:** `fiddle` 1.x (from 1.1), `json` 2.7 to 3.x, `logger`
  1.x (from 1.6), `openssl` 3.2 to 4.x, `opentelemetry-api` 1.x (from 1.4), and for the AWS cache
  `aws-sdk-secretsmanager` 1.x (from 1.100). A later major version needs a later HkdfGuard release.
- **The native library 0.9.4 or later** on every host that opens key files: macOS (Apple silicon, 13
  or later), Linux and Windows. The loaders refuse anything older. On Linux the version is the one the
  library states itself, which it does from 0.9.5 on. For 0.9.4 it is the installed dpkg or RPM
  package's, so a 0.9.4 library copied from the container overlay image or the tarball is refused;
  0.9.5's loads. The
  macOS loader uses a per-user install only after
  `HkdfGuard::Native::Interop.allow_mac_user_install`. The macOS loader also refuses to
  load with any `DYLD_*` variable set that could redirect it, the two `DYLD_FALLBACK_*` ones
  included, and the Windows loader a library signed with a certificate that is revoked or in an
  Untrusted Certificates store.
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
  Both file caches match names ignoring ASCII case on every platform, as values are bound; a folder
  holding two files whose names differ only in case is refused for that name.
- `hkdfguard-encryptedconfiguration`: `ProtectedConfiguration` over a Hash, `ENV` or YAML.
- `hkdfguard-options`, `-options-certificate`: settings read from configuration, validated; certificates
  from PKCS#12 and PEM files or a Linux OpenSSL provider (`tpm2`, `pkcs11`). A PEM certificate file
  (`File.Path`, `Linux.CertificateFile`) that holds a private key too is refused, as is a PKCS#12 file
  without a MAC, even of certificates alone, unless `File.AllowUnprotectedPrivateKey` is
  set and no password is named. An empty password secret counts as missing, and a key under the empty
  password is loaded only with that setting.
- `hkdfguard-integration-hashicorpvault`, `-cache-hashicorpvault`: a Vault client and a KV cache. The
  cache keeps a `StaticVaultToken` encrypted under the ring's current key as it rotates; for the
  client, use `StaticVaultToken#keep_current` or pass `key_ring:`. A successful answer without Vault's
  `data` object (for KV version 2, its `metadata` object) raises `InvalidDataError` rather than reading
  as a missing secret, so a collection never answers with a later source's value instead.
  Likewise a 404 is a missing secret only when it is Vault's: an empty `errors` list, or a deleted
  version's `metadata`. A proxy's 404 raises `HttpRequestError`. Plain `http` is sent only over a
  connection that reached a loopback address, and `require_https` refuses it there too. `VAULT_CACERT`,
  `VAULT_CACERT_BYTES`, `VAULT_CAPATH`, `SSL_CERT_FILE` and `SSL_CERT_DIR` choose the trusted CAs only with
  `allow_ca_from_environment`. A secrets engine's mount path or KV version 1 secret path with the segment
  `sys`, `auth` or `identity` is refused unless `allow_reserved_mount_segments` allows it. A PKCS#12 trust store or client key
  store without a MAC, or with a private key in the clear, is refused.
- `hkdfguard-cache-awssecretsmanager`, `-cache-azurekeyvault`, `-cache-googlesecretmanager`: caches
  over the cloud secret stores. A 404 is a missing secret only when it is the store's own (Secret
  Manager's `NOT_FOUND`, Key Vault's `SecretNotFound`); a proxy's or gateway's raises. The AWS cache
  refuses a client with TLS verification off, or a plain `http` endpoint that isn't loopback.
  `AzureCliCredential` takes the CLI's absolute path and never searches `PATH`.
- `hkdfguard-integration-configurationresolver`: `${name}` templates resolved from the caches.
  `invalidate(name)` forgets every spelling of the name that differs only in ASCII case.
  It keeps at most eight such spellings (`MAX_CACHED_SPELLINGS`), so lookups can't cache one value
  once per spelling.

### Cache telemetry

- `hkdfguard.cache.operations` counts every lookup a `ProtectedCache` or remote secret cache decrypts,
  under `hkdfguard.cache.decrypt`, as `success`, `not_found` or `error`, beside each add and fetch. File
  caches count their loads only, and collections nothing of their own.
- A cached value that doesn't decrypt is logged as event 2 (`OperationFailed`; every
  `event_name` is .NET's).
- A secret's name is logged, and recorded on a span, only with sensitive logging on. Otherwise an AWS
  error's message has it withheld, a refused JSON secrets file names no member and quotes none of its
  text, and the Vault client's retry and redirect events show `[name withheld]` for the request's path
  and a redirect's scheme, host and port alone. The errors raised to the caller are the ones logged.
- A log message is always one line: control and invisible formatting characters in it, such as a line
  break in a store's error message, are replaced by `?`. A refusal's error message shows the store's
  text the same way.
- Event 1 ("completed", logged only with sensitive logging on) is written once the operation has
  succeeded, or the fetch has returned, and never for one that failed.

- A secret-store cache remembers a missing name for 5 seconds (`miss_lifetime`), so a secret created
  after a lookup missed it can take that long to appear.

### Known limitations

- `CertificateOptionsLoader` doesn't read the Windows certificate store or the macOS keychain itself;
  pass a `store_reader`, or use a PKCS#12 file.
- The real-store tests of the cloud caches haven't run against AWS, Azure or Google yet.
- Ruby isn't yet a driver in `hkdfguard-interop-tests`; the formats are checked against the .NET
  corpus and AEAD vectors instead.
- What Ruby can't promise about copies of secrets is in the README, under "What Ruby can't promise".
