# hkdfguard-ruby

HkdfGuard for Ruby: encrypted secrets and configuration under a key the host's TPM, Secure Enclave or
Platform Crypto Provider holds. A port of the HkdfGuard libraries (everything in `hkdfguard-dotnet`
except the `HkdfGuard.Pipeline.*` projects), with the same formats byte for byte: a value encrypted by
any port decrypts here, and the other way round. The plan and progress are in
[docs/plans/ruby-port-plan.md](docs/plans/ruby-port-plan.md).

Version 0.9.4. Ruby 3.3 or later, linked against OpenSSL 3.

## Gems

| Gem | Ports |
|---|---|
| `hkdfguard-diagnostics` | HkdfGuard.Diagnostics: logging events and telemetry names |
| `hkdfguard-abstractions` | HkdfGuard.Abstractions: `AeadValue`, `SecretBuffer`, errors, protected caches |
| `hkdfguard-cryptoprovider-managed` | AES-256-GCM and ChaCha20-Poly1305 over OpenSSL |
| `hkdfguard-dataencryptionkey` | `DataEncryptionKey`, `DataProtector`, `KeyRing` |
| `hkdfguard-native-interop` | The verified loaders (macOS, Linux, Windows) and the Fiddle binding to the native library, `ProcessHardening`, and `SessionMemory` (Windows: room for the library's locked session memory) |
| `hkdfguard-native` | `NativeCryptoProvider`, its factory, and `NativeSecretSource` |
| `hkdfguard-securefile` | `TrustedFile` and `KeyFileTrust`: reads a file only from a location no untrusted account can write |
| `hkdfguard-cache` | `ProtectedCache`, `ProtectedCacheCollection`, `FilePerSecretCache`, `RemoteSecretCache` and the JSON capture scanner |
| `hkdfguard-cache-jsonsecretsfile` | `JsonSecretsFileReadOnlyCache` |
| `hkdfguard-encryptedconfiguration` | `ProtectedConfiguration`: decrypts values from a Hash, `ENV` or flattened YAML |
| `hkdfguard-options` | `HkdfGuardOptions`: reads, validates and applies the .NET `HkdfGuard` settings |
| `hkdfguard-integration-hashicorpvault` | `VaultClient`: a HashiCorp Vault client that holds tokens only encrypted, with a typed API generated from Vault's OpenAPI document |
| `hkdfguard-cache-hashicorpvault` | `HashiCorpVaultSecretCache`: a read-only cache over a Vault KV secrets engine |
| `hkdfguard-cache-awssecretsmanager` | `AwsSecretsManagerSecretCache`: a read-only cache over AWS Secrets Manager, using the AWS SDK |
| `hkdfguard-cache-azurekeyvault` | `AzureKeyVaultSecretCache`: a read-only cache over an Azure Key Vault, using its REST API, with `AzureCliCredential` and `ManagedIdentityCredential` |
| `hkdfguard-cache-googlesecretmanager` | `GoogleSecretManagerSecretCache`: a read-only cache over Google Cloud Secret Manager, using its REST API |
| `hkdfguard-integration-configurationresolver` | `ConfigurationItemResolver` and its value providers, `ProtectedCacheValueProvider`, and `ResolvingProtectedCacheCollection`: resolves `${name}` items in templates from protected caches, writing values straight into a `SecretBuffer` |
| `hkdfguard-options-certificate` | `CertificateOptions`, their validator, and `CertificateOptionsLoader`: a TLS certificate from a PKCS#12 or PEM file, or with a key a Linux OpenSSL provider (`tpm2`, `pkcs11`) holds, optionally pinned by thumbprint |
| `hkdfguard` | A meta-gem that requires the core gems (diagnostics through native). Add the others as needed |


Install the core with `gem "hkdfguard"`, and add the others as needed:

```ruby
gem "hkdfguard"
gem "hkdfguard-encryptedconfiguration"
gem "hkdfguard-cache-jsonsecretsfile"
```

Every gem's version is the same, and each depends on its siblings at exactly that version.

## Example

A key ring over a key file the native library opens, and configuration whose secrets are stored
encrypted:

```ruby
require "hkdfguard"
require "hkdfguard/encrypted_configuration"

ring = HkdfGuard::DataEncryptionKey::KeyRingBuilder.new
         .with_service_name("com.example.orders")
         .with_crypto_provider_factory(HkdfGuard::Native::NativeCryptoProviderFactory.new)
         .with_key_file(1, "/Library/Application Support/HkdfGuard/keys/orders.v1.key")
         .build

config = HkdfGuard::EncryptedConfiguration::ProtectedConfiguration.new(ENV, ring)
secret = config.decrypt_bytes("ConnectionStrings:Orders") # a SecretBuffer, or nil
begin
  secret.with_bytes { |text| connect(text) } # a copy, wiped when the block returns
ensure
  secret&.close
end
config["Host"]                                # plain values read as before
ring.close
```

Each value is bound to its key: one moved under another key fails authentication. A value is
written as `enc::v<version>::<base64>`, by any port's `DataProtector` for
`ProtectedConfigurationPurpose.for(key)`, or by a secrets pipeline.

On Windows, a process that holds more than two or three keys at once (key files and native
ephemeral keys together) first calls `HkdfGuard::Native::Interop::SessionMemory.reserve(sessions)`,
once, before building a ring; see [Locked session memory on Windows](#locked-session-memory-on-windows).

For development without the native library, `HkdfGuard::CryptoProvider::Managed::ManagedCryptoProviderFactory`
and `.with_ephemeral_key(1)` give a ring whose key lives only in memory.

How-tos: [a Rails application](docs/how-to/configure-a-rails-application.md),
[resolving configuration templates](docs/how-to/resolve-configuration-templates.md),
[certificate options](docs/how-to/use-certificate-options.md),
[a certificate's password as a protected secret](docs/how-to/protect-a-certificate-password.md), and
[the HashiCorp Vault client](docs/how-to/use-hashicorp-vault-client.md).

## Native access

`hkdfguard-native` opens key files through the HkdfGuard native library, installed separately with
its own package, and called through Fiddle (Ruby's standard library; not the `ffi` gem, whose C
extension would load from a usually user-writable gem directory before any check runs). The library is
opened only by its absolute path, and only after `hkdfguard-native-interop` has verified it:

- **macOS** (Apple silicon, 13 or later):
  `/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib`. The per-user install, which any
  program running as the user can replace, is used only when that is missing and the application has
  called `HkdfGuard::Native::Interop.allow_mac_user_install` before anything loads the library: for a
  developer machine. Owner and permissions of the file and every folder above it, no injecting or substituting `DYLD_*` variable
  (`DYLD_LIBRARY_PATH` and the `DYLD_FALLBACK_*` ones included, whatever they hold) in the
  environment the process started with (`sysctl KERN_PROCARGS2`, read when the gem is required; if
  it can't be read, or was overwritten by a process title change, the load is refused) or in the
  current one, the HkdfGuard team's Developer ID signature and its revocation, version 0.9.4 or
  later, and, once loaded, that the image dyld mapped is the file checked.
- **Linux**: `libhkdfguard.so.1` in the multiarch directory or `/usr/lib64`. Root ownership of every
  path walked, `LD_LIBRARY_PATH`/`LD_PRELOAD`/`LD_AUDIT` in the environment the process started with
  (`/proc/self/environ`, read when the gem is required; if it can't be read, or was overwritten, the
  load is refused) and in the current one, the Ruby executable's `DT_RPATH` (searched before
  `LD_LIBRARY_PATH`, so each of its directories must be root's too, `$ORIGIN` being the executable's
  directory), every object the dynamic linker would load (asked in list mode, which runs none of them),
  and after loading, every object it did load. The library must be 0.9.4 or later: by the version it
  states in an ELF note, which it has from 0.9.5 on however it was installed (a package, the container
  overlay image or the tarball), or, for 0.9.4, which has none, by dpkg's or rpm's record of its package,
  `libhkdfguard1` (`hkdfguard-libs` on Fedora-family distributions). A library with neither is refused,
  and so is one without a note whose package is recorded as 0.9.5 or later. Require the HkdfGuard gems before changing the process
  title (`Process.setproctitle`, `$0 =`).
- **Windows**: `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll`, its ACLs, publisher signature (refused
  if its certificate is revoked or explicitly distrusted), PE header and version, with imports from
  System32 only. The decision logic is tested on every OS, and the Windows system calls themselves
  (here, in `TrustedFile` and in `SessionMemory`) are tested on Windows, against an installed native
  library.

Any failed check raises; there is no fallback and no override. Calls that need a KEK work only for a
service provisioned beforehand. `HkdfGuard::Native::Interop::ProcessHardening.apply` opts the whole
process in to the native library's hardening (no core dumps, no same-user debugger or memory access);
its strict form needs a Hardened Runtime signature on the executable, which a stock `ruby` binary
doesn't have.

### Locked session memory on Windows

The Windows library locks every open key's memory into RAM with `VirtualLock`, so it is never
written to the page file: **28 KiB per session** (each key file, and each native ephemeral key),
plus **4 KiB once per process**. Windows limits what a process may lock by its minimum working set,
which starts at 200 KiB: about six sessions in a process that locks nothing else, fewer than the
default `SessionMaxSessions` of 8. The library never raises it itself; the application does. If it
doesn't, the session past what fits is refused with `MemoryProtectionFailed` (-118), which
`KeyRingBuilder#build` raises as a `HkdfGuard::CryptographicError`. It depends on how many keys are
open, so a process can run for weeks and then fail when a key rotation adds one.

`HkdfGuard::Native::Interop::SessionMemory.reserve` raises the working set by what a number of
sessions lock. Call it once, early in startup, before the first key ring is built:

```ruby
# SessionMaxSessions, plus the native ephemeral keys held at once
HkdfGuard::Native::Interop::SessionMemory.reserve(8 + 2)
```

Count every session the process holds at once:

- each key file, once per identity that uses it, up to the policy's `SessionMaxSessions` (8 by
  default, at most 64). Rings over the same key file share its session, and the session outlives
  the ring until it has gone unused for `SessionIdleSeconds` (15 minutes by default), so count a
  key file a ring used recently as well as one in use.
- each native ephemeral key held, up to `SessionMaxWrappedSessions` (16 by default, at most 256).
  Its session ends when its ring closes. Managed ephemeral keys lock nothing.

Sizing for the policy's limits (`8 + 16` by default) covers anything the library will open. Add
room for anything else the process locks. Each call adds to what earlier calls reserved, so call it
once. A process that holds no more than two or three keys at once doesn't need it.

It raises the maximum working set and then the minimum, keeping both limits soft, as they are by
default: Windows doesn't hold the process to them, and only locked pages are guaranteed to stay in
RAM. It needs the "Increase a process working set" right (`SeIncreaseWorkingSetPrivilege`), which
Windows grants to Users by default; if Windows refuses, it raises `HkdfGuard::InvalidOperationError`
and changes nothing. `SessionMemory.bytes_for(sessions)` gives the number of bytes it adds.

On Linux and macOS it does nothing, so cross-platform code can call it unconditionally. There the
library locks with `mlock`, bounded by `RLIMIT_MEMLOCK`, which the service's configuration sets
(`LimitMEMLOCK=` in a systemd unit), not the process.

## What Ruby can't promise

The .NET libraries keep secrets in pinned memory they zero, and a process can't be changed from
inside without its own code being loaded. Ruby offers less, and these gems can't make up for it:

- **Copies the gems never see.** A secret in a Ruby String can be copied by the interpreter before
  it reaches a gem: by string building, encoding conversion, `JSON.parse`, `Net::HTTP`'s header and
  body handling, OpenSSL's buffers, and the garbage collector, which can move (and with compaction,
  copy) a String's bytes. A frozen String can't be wiped at all. So the gems keep secrets in
  `HkdfGuard::SecretBuffer`s, memory allocated outside the Ruby heap and zeroed on `wipe`, `close` and
  by a finalizer; take values as `decrypt_bytes` and read them with `with_bytes`, whose copy is
  wiped when the block returns. `decrypt`, which returns a String, can't be wiped: use it only where
  a String is what the next library needs anyway.
- **Buffers below the capture.** The remote caches capture a response body as it arrives and wipe
  it, but not what `Net::HTTP` and OpenSSL held while it was read.
- **The managed cipher's key.** `OpenSSL::Cipher` copies its key into OpenSSL's context, as .NET's
  does. OpenSSL clears it when the context is freed, but that happens when the garbage collector
  frees the `Cipher`, at a time Ruby doesn't let the gems choose.
- **Code in the same process.** Any Ruby code in the process can redefine any method, these gems'
  included, and C extensions load from gem directories before any check here runs. The gems verify
  *which file* the native library is, not that nothing else in the process has been tampered with.
  Run with a root-owned Ruby and gems, a frozen bundle (`bundle config set frozen true`), no `RUBYOPT`
  or `RUBYLIB`, and a service environment no one else can change.
- **No async APIs.** .NET's `*Async` members are synchronous here; long work (key rotation) runs on a
  thread, and remote fetches block their caller.

## Differences from .NET

By design, besides the above:

- `close` (idempotent) replaces `Dispose`; durations are seconds; methods are snake_case.
- Errors are a hierarchy under `HkdfGuard::Error`, named after .NET's exceptions
  (`CryptographicError`, `AuthenticationTagMismatchError`, `KeyNotFoundError`, ...), with the same
  messages where .NET's tests pin them. `ArgumentError` is Ruby's own.
- The caches for Azure Key Vault and Google Secret Manager call the REST APIs, not an SDK. Azure ships
  `AzureCliCredential` (which takes the CLI's absolute path, such as `command: "/usr/bin/az"`, and never
  looks it up in `PATH`) and `ManagedIdentityCredential` instead of `DefaultAzureCredential`; Google takes
  a googleauth credential or anything answering `token(scope)`.
- The Vault client makes one connection per request with `Net::HTTP`, and its generated methods are
  snake_case (`secrets.kv_v2_read`).
- `CertificateOptionsLoader` returns a `LoadedCertificate` (certificate, key, chain) that configures an
  `OpenSSL::SSL::SSLContext`. It doesn't read the Windows certificate store or the macOS keychain
  itself, since OpenSSL can't use the key either holds: give it a `store_reader`, or export the
  certificate to a PKCS#12 file. A Linux provider key is read from a TSS2 key file or a `pkcs11:` URI,
  not a `handle:`.
- A remote cache's error names the secret only with sensitive logging on (`Telemetry::CACHE`); otherwise
  it says "a secret", and the name is withheld from the store's own message (the AWS SDK's included),
  since a failed fetch is logged. A JSON secrets file's errors name its members on the same condition.
  .NET's exceptions always name them; only what it logs doesn't.
- A store's `Subject` matches ignoring the case of ASCII letters only, where .NET ignores case for
  every letter: `CN=apı.example.com` (dotless ı) doesn't match `CN=api.example.com` here.
- A PKCS#12 file holding a private key must have a MAC and keep the key encrypted, and the key must be
  its certificate's, unless `File.AllowUnprotectedPrivateKey` is set and no password is
  named. A PEM key file opened with a
  password must hold exactly one `ENCRYPTED PRIVATE KEY` block and no other private key.
- The Vault client follows a redirect only to its address's own scheme, host and port, or to an origin
  in `redirect_hosts`; .NET follows one to any host. Its switches must be `true` or `false`, and
  `request_timeout` also bounds reading the response's headers, which are capped at 64 KiB.
- `HkdfGuardOptions.from_h(hash, strict: true)` refuses keys it doesn't know, and one option given under
  two spellings (`Path` and `path`). Without `strict`, it ignores them, keeping the first spelling, but
  warns (through `logger:`, or to standard error). .NET's binder ignores unknown keys silently.
- A key ring, or a managed key, built before a `fork` refuses to encrypt in the child
  (`InvalidOperationError`); decryption still works. Build them after forking.
- A `SecretBuffer` can't be `dup`ed or `clone`d, and its reads, writes and `close` are serialised.
- `Marshal.dump` refuses a `SecretBuffer`, a crypto provider and a `LoadedCertificate` (`TypeError`),
  since the dump would hold the secret in the clear.

The full list, phase by phase, is in the [plan](docs/plans/ruby-port-plan.md#7-progress).

## Development

You need Ruby 3.3 or later with OpenSSL 3. The repo is developed with rbenv and Ruby 3.4.

```sh
bundle install
bundle exec rake                       # the license check, then every gem's tests
bundle exec rubocop
bundle exec rake coverage              # tests with SimpleCov; each gem must stay at 100% line and branch
bundle exec rake test:native-interop   # one gem: test:<gem name without "hkdfguard-">
```

The Vault client's typed API (`lib/hkdfguard/integration/hashicorp_vault/generated`) is generated
from the gem's copy of `openapi.json`, narrowed by `generator.json`, both in its `generator` folder.
Regenerate after changing either with `bundle exec rake vault:generate`. A test fails if the checked-in
code differs from what the generator writes.

The Vault tests run against a fake Vault on loopback. To also run them against a real Vault dev server,
set `HKDFGUARD_TEST_VAULT_ADDR` (a loopback address) and `HKDFGUARD_TEST_VAULT_TOKEN`, plus
`HKDFGUARD_TEST_VAULT_SECRET_NAME` (`path#key`) for the cache's tests. Without them those tests are
skipped. The client's tests write under `secret/hkdfguard-client-test/`.

The cloud secret store caches are tested against stubbed responses (AWS) or a fake HTTPS store on
loopback (Azure, Google). Each also has tests against a real store that are skipped unless you name a
secret to read; none of them list, write or delete secrets:

| Store | Variables | Credentials |
|---|---|---|
| AWS Secrets Manager | `HKDFGUARD_TEST_AWS_SECRET_NAME`; optionally `HKDFGUARD_TEST_AWS_SECRET_JSON` | The SDK's defaults (environment, shared config, instance role) |
| Azure Key Vault | `HKDFGUARD_TEST_AZURE_SECRET_ID` (`https://{vault}.vault.azure.net/secrets/{name}`); optionally `HKDFGUARD_TEST_AZURE_SECRET_JSON` and `HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS=true` | `az login`, or the host's managed identity with `HKDFGUARD_TEST_AZURE_CREDENTIAL=managed-identity` |
| Google Secret Manager | `HKDFGUARD_TEST_GOOGLE_SECRET_NAME` (`projects/{project}/secrets/{secret}`); optionally `HKDFGUARD_TEST_GOOGLE_SECRET_JSON` | `gcloud auth application-default login` |

A `*_SECRET_JSON` variable holds the JSON object the secret is expected to contain. When it is set, the
tests also compare the whole value and each key (`name#key`) with it.

The certificate loader's Linux provider path also has tests against a real provider, skipped unless
`HKDFGUARD_TEST_PROVIDER_CERTIFICATE` (the certificate file) and `HKDFGUARD_TEST_PROVIDER_KEY_URI` (a TSS2
PRIVATE KEY file, or a `pkcs11:` URI) are set; `HKDFGUARD_TEST_PROVIDER` names the provider (`tpm2` by
default). They load the certificate, sign with its key and serve a TLS handshake with it. A software TPM
is enough:

```sh
swtpm socket --tpm2 --tpmstate dir=$HOME/swtpm --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
  --flags not-need-init,startup-clear --daemon
export TPM2OPENSSL_TCTI="swtpm:host=127.0.0.1,port=2321"
openssl genpkey -provider tpm2 -provider base -algorithm EC -pkeyopt group:P-256 -out key.pem
openssl req -provider tpm2 -provider default -new -x509 -key key.pem -subj "/CN=tpm.example" -out cert.pem
```

Integration tests run against the installed native library and a provisioned test service. Set
`HKDFGUARD_TEST_SERVICE` to choose the service. If no provisioned service is found, the tests are skipped.

## Building and releasing

```sh
bundle exec rake build         # every gem into pkg/, reproducibly
bundle exec rake build:check   # the checks a release runs: TAG=v0.9.4 also checks the version
```

A gem's bytes depend only on the commit and the Ruby that builds it: every file is stamped with
`SOURCE_DATE_EPOCH`, or the last commit's time, and holds the RubyGems version in its metadata. CI
builds every gem on Linux and on macOS, each from its own checkout with `.ruby-version`'s Ruby, and
compares them; each release's notes name the Ruby and RubyGems it was built with. A gem holds only the
files git tracks, so build from a checkout, after `git add` for a new file.

`.github/workflows/ci.yml` tests every push and pull request on Linux, macOS and Windows with Ruby 3.3
and 3.4, tests the release scripts (`rake test:scripts`), runs RuboCop, and builds and checks the gems.
`.github/workflows/release.yml` publishes every gem together when a version tag is pushed:

1. The tag must be an annotated tag on `main`, signed (SSH) by a key in `main`'s
   `.github/release-signers`, naming itself and the tagged commit, and equal to `v` + `VERSION`.
2. CI runs again, then the gems are built, uploaded and checked (`scripts/check_gems.rb`: one gem per
   folder, one version, the license, MFA and RubyGems.org as the only push host, sibling dependencies
   pinned exactly and every other one on its list with its range, no extension or executable, files
   only under `lib/hkdfguard/` and exactly those the specification lists, no file in two gems). A
   version already on RubyGems.org as other bytes stops the release here.
3. In the `github-release` environment: build provenance is attested for every gem (Sigstore,
   keyless), and a GitHub Release is created with the gems and their SHA-256 sums.
4. In the `rubygems` environment: the same gems are pushed to RubyGems.org, each after its
   dependencies, with trusted publishing, so no API key is stored. A re-run skips a version already
   pushed only when RubyGems.org serves the same bytes (SHA-256); otherwise it fails.

To release: set `VERSION`, merge to `main`, then:

```sh
git tag -s v0.9.4 -m v0.9.4
git push origin v0.9.4
```

A version RubyGems calls a pre-release (`1.1.0.rc1`), and any 0.x version, is a GitHub pre-release.

One-time setup, before the first release:

- Environments `github-release` and `rubygems`, each restricted to `v*` tags, with required
  reviewers: a version pushed to RubyGems.org can be yanked, never replaced.
- On RubyGems.org, a trusted publisher on every gem for repository `runsecure/hkdfguard-ruby`,
  workflow `release.yml`, environment `rubygems`. For a gem not yet published, a pending trusted
  publisher, and the repository variable `RUBYGEMS_OWNER_ID` set to the owning account's ID.
- A tag ruleset for `v*` tags, restricting who may create, update or delete them. Anyone who can push a
  tag runs the tagged commit's own copy of the workflow, so the ruleset and the environments'
  reviewers are the controls that hold.
- Review of workflow changes on `main`: a `.github/CODEOWNERS` naming the release owners for
  `/.github/`, with the `main` ruleset requiring code-owner review, so a pull request can't change a
  release's checks unreviewed.

Before approving a release's `github-release` or `rubygems` deployment, compare the workflow that run
used with `main`'s; any difference means the tagged commit changed its own checks:

```sh
git fetch origin main --tags
git diff origin/main v0.9.4 -- .github/workflows/
```

### Verifying a gem

```sh
gh attestation verify hkdfguard-abstractions-0.9.4.gem --repo runsecure/hkdfguard-ruby \
  --signer-workflow runsecure/hkdfguard-ruby/.github/workflows/release.yml --source-ref refs/tags/v0.9.4
```

Or compare it with the release's `SHA256SUMS`, or build the tagged commit yourself (`rake build`) and
compare the bytes.
