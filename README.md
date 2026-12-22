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
| `hkdfguard-cache-awssecretsmanager` | `AwsSecretsManagerSecretCache`: a read-only cache over AWS Secrets Manager, using the AWS SDK |
| `hkdfguard-cache-azurekeyvault` | `AzureKeyVaultSecretCache`: a read-only cache over an Azure Key Vault, using its REST API, with `AzureCliCredential` and `ManagedIdentityCredential` |
| `hkdfguard-cache-googlesecretmanager` | `GoogleSecretManagerSecretCache`: a read-only cache over Google Cloud Secret Manager, using its REST API |
| `hkdfguard-integration-configurationresolver` | `ConfigurationItemResolver` and its value providers, `ProtectedCacheValueProvider`, and `ResolvingProtectedCacheCollection`: resolves `${name}` items in templates from protected caches, writing values straight into a `SecretBuffer` |
| `hkdfguard-options-certificate` | `CertificateOptions`, their validator, and `CertificateOptionsLoader`: a TLS certificate from a PKCS#12 or PEM file, or with a key a Linux OpenSSL provider (`tpm2`, `pkcs11`) holds, optionally pinned by thumbprint |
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
