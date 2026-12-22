# hkdfguard-ruby

A Ruby port of the HkdfGuard libraries (everything in `hkdfguard-dotnet` except the
`HkdfGuard.Pipeline.*` projects). The plan and progress are in
[docs/plans/ruby-port-plan.md](docs/plans/ruby-port-plan.md).

## Gems

| Gem | Ports |
|---|---|
| `hkdfguard-diagnostics` | HkdfGuard.Diagnostics: logging events and telemetry names |
| `hkdfguard-abstractions` | HkdfGuard.Abstractions: `AeadValue`, `SecretBuffer`, errors, protected caches |
| `hkdfguard-cryptoprovider-managed` | AES-256-GCM and ChaCha20-Poly1305 over OpenSSL |
| `hkdfguard-dataencryptionkey` | `DataEncryptionKey`, `DataProtector`, `KeyRing` |
| `hkdfguard-native-interop` | The verified loaders (macOS, Linux, Windows) and the Fiddle binding to the native library |
| `hkdfguard-native` | `NativeCryptoProvider`, its factory, and `NativeSecretSource` |
| `hkdfguard-securefile` | `TrustedFile` and `KeyFileTrust`: reads a file only from a location no untrusted account can write |
| `hkdfguard-cache` | `ProtectedCache`, `ProtectedCacheCollection`, `FilePerSecretCache`, `RemoteSecretCache` and the JSON capture scanner |
| `hkdfguard-cache-jsonsecretsfile` | `JsonSecretsFileReadOnlyCache` |
| `hkdfguard-encryptedconfiguration` | `ProtectedConfiguration`: decrypts values from a Hash, `ENV` or flattened YAML |
| `hkdfguard-options` | `HkdfGuardOptions`: reads, validates and applies the .NET `HkdfGuard` settings |
| `hkdfguard-integration-hashicorpvault` | `VaultClient`: a HashiCorp Vault client that holds tokens only encrypted, with a typed API generated from Vault's OpenAPI document |
| `hkdfguard-cache-hashicorpvault` | `HashiCorpVaultSecretCache`: a read-only cache over a Vault KV secrets engine |
| `hkdfguard` | A meta-gem that requires the core gems (diagnostics through native). Add the others as needed |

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

Integration tests run against the installed native library and a provisioned test service. Set
`HKDFGUARD_TEST_SERVICE` to choose the service. If no provisioned service is found, the tests are skipped.
