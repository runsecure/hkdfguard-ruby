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
| `hkdfguard-cache` | `ProtectedCache`, `ProtectedCacheCollection`, `FilePerSecretCache` |
| `hkdfguard-cache-jsonsecretsfile` | `JsonSecretsFileReadOnlyCache` |
| `hkdfguard-encryptedconfiguration` | `ProtectedConfiguration`: decrypts values from a Hash, `ENV` or flattened YAML |
| `hkdfguard-options` | `HkdfGuardOptions`: reads, validates and applies the .NET `HkdfGuard` settings |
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

Integration tests run against the installed native library and a provisioned test service. Set
`HKDFGUARD_TEST_SERVICE` to choose the service. If no provisioned service is found, the tests are skipped.
