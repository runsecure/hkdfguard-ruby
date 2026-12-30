# Call Vault's API with the HashiCorp Vault client

This page uses `VaultClient`, from the gem `hkdfguard-integration-hashicorpvault`, to call
HashiCorp Vault's HTTP API from Ruby. It covers logging in, managing tokens, the KV and cubbyhole
secrets engines and the transit engine. Generic methods reach anything else Vault exposes. The last
section reads secrets through `HashiCorpVaultSecretCache`, from `hkdfguard-cache-hashicorpvault`.

`VaultClient` is a port of HashiCorp's
[vault-client-go](https://github.com/hashicorp/vault-client-go). It's generated from the same
OpenAPI spec, but only for the endpoints HkdfGuard needs. It's the Ruby counterpart of .NET's
`HkdfGuard.Integration.HashiCorpVault`. Like the rest of HkdfGuard, it holds Vault tokens only in
protected form.

To read secrets into memory your application uses, prefer `HashiCorpVaultSecretCache`
([section 6](#6-read-secrets-through-the-cache)). It reads each secret straight into a buffer that
is wiped, and keeps it encrypted. `VaultClient` returns response data as ordinary Strings, Hashes
and models, like any other API client.

## 1. Install the gems

```ruby
gem "hkdfguard"
gem "hkdfguard-integration-hashicorpvault"
gem "hkdfguard-cache-hashicorpvault" # for the secret cache
```

Requests go through the standard library's `Net::HTTP` and `OpenSSL`. Each request opens a connection
of its own and closes it once Vault has answered, so a client has nothing to close. Require the
client with `require "hkdfguard/integration/hashicorp_vault"`; its classes are in
`HkdfGuard::Integration::HashiCorpVault`, and its models in
`HkdfGuard::Integration::HashiCorpVault::Schema`. The examples call the module `V`:

```ruby
require "hkdfguard"
require "hkdfguard/integration/hashicorp_vault"

V = HkdfGuard::Integration::HashiCorpVault
```

The examples need your application's key ring, built over the service's key file. (They were checked
against the gem's fake Vault on loopback, with a ring holding a managed ephemeral key; not against a
real Vault server.)

```ruby
key_ring = HkdfGuard::DataEncryptionKey::KeyRingBuilder.new
             .with_service_name("com.example.orders")
             .with_crypto_provider_factory(HkdfGuard::Native::NativeCryptoProviderFactory.new)
             .with_key_file(1, "/etc/hkdfguard/keys/com.example.orders/orders.v1.key")
             .build
```

## 2. Create a client

A client needs a token protector: a protector on your application's key ring, created for
`VaultClient::TOKEN_PURPOSE`. Every token the client holds is encrypted with it.

```ruby
token_protector = key_ring.create_protector(V::VaultClient::TOKEN_PURPOSE)

vault = V::VaultClient.new(token_protector, V::VaultClientOptions.new(address: "https://vault.example.com:8200"))
```

Or take every setting from the environment variables vault-client-go and the `vault` CLI read
(`VAULT_ADDR`, `VAULT_AGENT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE` and the rest; those that weaken
or replace the check of Vault's certificate need your say-so, see [TLS](#tls)):

```ruby
vault = V::VaultClient.new(token_protector, V::VaultClientOptions.from_environment(token_protector))
```

`from_environment` protects `VAULT_TOKEN` with the protector you pass. Without one, it ignores
`VAULT_TOKEN`. It reads `ENV` unless you pass `env:`. A value that can't be used raises
`HkdfGuard::FormatError`, whose message names the variable but never quotes it, since `VAULT_ADDR`
can hold credentials. The options are a plain object: change what it read before you make the client,
which copies them. If the ring retires keys, pass `key_ring: key_ring` too; see "Keep the token current"
below.

`VaultClientOptions` also sets `request_timeout` (seconds, 60 by default, for the whole request
including retries; 0 for none), `max_response_bytes` (16 MiB by default), `retry_options` (a
`VaultRetryOptions`), `rate_limiter` (a `VaultRateLimiter`), `follow_redirects`, `redirect_hosts`,
`namespace` and `enforce_read_your_writes_consistency`. `address` may also be
`unix:///path/to/agent.sock`, for a Vault Agent's socket; on Windows, `unix:///C:/path/to/agent.sock`
or `unix://C:/path/to/agent.sock`. The switches (`allow_unencrypted_http`, `require_https`,
`follow_redirects` and `enforce_read_your_writes_consistency`) must be `true` or `false`, and
`VaultTlsOptions`' (`insecure_skip_verify`, `allow_ca_from_environment`) those or `nil`: a string such as
`"false"` raises `ArgumentError`.

A Vault that isn't on a loopback address is reached through the environment's proxy, as Net::HTTP
reads it: `http_proxy` (or `HTTP_PROXY`) and `no_proxy`, for an `https` address too. `https_proxy` is
not read. The proxy's reply to `CONNECT` is within `request_timeout`, but with a timeout of 0 nothing
bounds it, so keep a timeout when a proxy is in the path.

A followed redirect may go only to the address's own scheme, host and port, or to an origin listed in
`redirect_hosts` (`["https://vault-2.example.com:8200"]`). Any other target raises
`VaultRedirectError` before the token is sent there.

> **Security:** The address must be `https`. Plain `http` is allowed only on a loopback address (a
> local Vault Agent or dev server), or when you set `allow_unencrypted_http`, because every request
> carries a token. Loopback means a loopback IP address (`127.0.0.1`, `[::1]`), or `localhost` only
> if it resolves to loopback addresses alone. The address each connection reached is checked too, before
> anything is sent on it, since a name is resolved again when the client connects. A request to a
> loopback address never goes through a proxy. Set `require_https` to refuse `http` on loopback as well,
> where any process on the machine could be what listens; a unix socket is still allowed.

### TLS

To trust a private CA or present a client certificate, set `tls` to a `VaultTlsOptions`. It takes PEM
files or PEM text, as vault-client-go does, or a password-protected PKCS#12 trust store
(`trust_store_file`) and client key store (`client_key_store_file`). A PEM client key must be
unencrypted: an encrypted one is refused, since there is nowhere to give its password. For a
password-protected client key, use a client key store.

Every TLS file must come from where only administrators could put it. The CA certificate file
(`VAULT_CACERT`), each file in the CA directory (`VAULT_CAPATH`), the client certificate and key
(`VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`) and both key stores are read through `TrustedFile` when the
client is made. Each is refused, with an `ArgumentError` naming the file, unless only administrators
(root), and the principals `VaultTlsOptions#file_trust` names, could have written or replaced it and
every folder above it. Whoever can add a CA certificate can have the client trust their own server
and send it the token. Add the account or group that deploys the files to `file_trust`, never the
account the application runs as, except on a developer machine:

```ruby
tls = V::VaultTlsOptions.new(
  server_certificate_file: "/etc/myapp/vault-ca.pem",
  file_trust: HkdfGuard::SecureFile::KeyFileTrust.new(unix_group_ids: [deploy_gid])
)
vault = V::VaultClient.new(token_protector, V::VaultClientOptions.new(address: "https://vault.example.com:8200",
                                                                      tls: tls))
```

A key store's password is given encrypted, by a protector on your key ring created for
`VaultTlsOptions::PASSWORD_PURPOSE`. It's decrypted only while the store is read:

```ruby
password_protector = key_ring.create_protector(V::VaultTlsOptions::PASSWORD_PURPOSE)
tls = V::VaultTlsOptions.new(
  client_key_store_file: "/etc/myapp/vault-client.p12",
  client_key_store_password: V::VaultTlsOptions.protect_password(password_protector, store_password), # wipes it
  password_protector: password_protector
)
```

A trust store or client key store its password doesn't protect is refused with an `ArgumentError`: one
with no MAC, even if it holds only certificates, or one with a private key in the clear. Export it again
with a password (`openssl pkcs12 -export`, `keytool`).

`insecure_skip_verify` (`VAULT_SKIP_VERIFY`) accepts any certificate Vault presents, and is logged
whenever it is used. It is for a throwaway dev server only. `from_environment` refuses
`VAULT_SKIP_VERIFY=true` with a `FormatError` unless you pass `allow_insecure_from_environment: true`,
so a variable alone never turns verification off. The secret cache takes the same
`VaultTlsOptions` through its own `tls` option.

Nor does a variable alone choose which CAs are trusted, which would let whoever sets it have the client
trust a server of theirs. `from_environment` refuses `VAULT_CACERT`, `VAULT_CACERT_BYTES` and
`VAULT_CAPATH` with a `FormatError` unless you pass `allow_ca_from_environment: true`. OpenSSL's own
`SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored unless you pass that, or set
`VaultTlsOptions#allow_ca_from_environment`: without a CA of your own, the client trusts the ones OpenSSL
was built to use. Each use of one of these variables is logged (event 4).

```ruby
options = V::VaultClientOptions.from_environment(token_protector, allow_ca_from_environment: true)
```

Errors keep secrets out of what gets logged. What Vault, or a proxy in front of it, answers is shown in
a message on one line, with `?` for each control character, and cut to 64 KiB; `errors` holds it as it
was. A response that isn't Vault's error list (a proxy's
page, say) is never quoted in the exception's message; it is in `raw_response_bytes`. An exception's
`request_uri` and `redirect_location` hold no user info, query or fragment, and an address that is
refused is quoted without them.

## 3. Authenticate

Log in with any auth method. The `auth` methods are generated, one per endpoint. The token in the
response is protected as the response is read, before the JSON is parsed: it is never a Ruby String,
and `auth.client_token` is a `StaticVaultToken` holding only the protected form. Hand it straight to
the client:

```ruby
login = vault.auth.app_role_login(V::Schema::AppRoleLoginRequest.new(role_id: role_id, secret_id: secret_id))
vault.token = login.auth.client_token
```

For a token you already hold, `vault.token = token` protects it, keeps only the protected form and
wipes the String you passed. `vault.protect_token(token)` gives the `StaticVaultToken` without setting
it, for one request's options. `clear_token` removes it, for endpoints that need none.

**Keep the token current.** A protected token is encrypted under the ring's key of the moment. A ring
with ephemeral keys retires each key (about 48 hours after it was made, by default), and a token still
under it stops decrypting: every request then raises `HkdfGuard::InvalidOperationError`. The client has
no ring, so give the token yours, and it is encrypted again under every new key before the old one can
retire:

```ruby
V::VaultClientOptions.from_environment(token_protector, key_ring: key_ring)             # VAULT_TOKEN
vault.token = V::StaticVaultToken.protect(token_protector, token, key_ring: key_ring)   # a token you hold
vault.token = login.auth.client_token.keep_current(token_protector, key_ring)           # a login's
```

`HashiCorpVaultSecretCache` does this itself for a `StaticVaultToken`. Your own provider must protect
its token again as the ring rotates, or on each request.

To log in, renew and replace tokens on your own schedule, implement `VaultTokenProvider`: its `token`
method returns a token protected by the client's protector. The client asks it once per request.

```ruby
# Logs in with AppRole, and again once 80% of the token's lease has passed.
class AppRoleTokenProvider
  include HkdfGuard::Integration::HashiCorpVault::VaultTokenProvider

  # login_client: a VaultClient made with the same token protector as the client this provider
  # serves, and no token of its own.
  def initialize(login_client, role_id, secret_id)
    @login_client = login_client
    @request = HkdfGuard::Integration::HashiCorpVault::Schema::AppRoleLoginRequest.new(role_id: role_id,
                                                                                         secret_id: secret_id)
    @lock = Mutex.new
  end

  def token
    @lock.synchronize do
      log_in if @token.nil? || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= @renew_at
      @token
    end
  end

  private

  def log_in
    auth = @login_client.auth.app_role_login(@request).auth
    @token = auth.client_token.token # still protected
    @renew_at = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (auth.lease_duration * 0.8)
  end
end

login_client = V::VaultClient.new(token_protector, V::VaultClientOptions.new(address: "https://vault.example.com:8200"))
vault = V::VaultClient.new(token_protector, V::VaultClientOptions.new(
  address: "https://vault.example.com:8200", token: AppRoleTokenProvider.new(login_client, role_id, secret_id)
))
```

These are the same token types `HashiCorpVaultSecretCache` takes. A protected token only works for
the protector it was protected with, though. The cache's purpose
(`HashiCorpVaultSecretCache::TOKEN_PURPOSE`) isn't the client's, so protect a token separately for
each. `VaultTokenSource` and `StaticVaultTokenSource` hand over a token in a `SecretBuffer`, for code
that runs before there is a key ring.

## 4. Call Vault

The generated methods are grouped as vault-client-go groups them. Only a subset of Vault's API is
generated: the endpoints listed in the gem's `generator/generator.json`.

| Group | What it has |
|---|---|
| `vault.auth` | Every auth method's login (`app_role_login`, `kubernetes_login`, `aws_login`, `cert_login`, `jwt_login`, ...), the JWT/OIDC browser flow and Okta push verification, and creating, looking up, renewing and revoking tokens |
| `vault.secrets` | The KV version 2 and 1 engines, cubbyhole, and the whole transit engine (encrypt, decrypt, rewrap, data keys, sign, verify, HMAC, random bytes, and creating, rotating, configuring and trimming keys) |
| `vault.system` | Health, seal status, leader status, the list of mounts, and wrapping (wrap, unwrap, rewrap, lookup) |

Configuring auth methods and other secrets engines, policies, identity and the rest of `sys/` aren't
generated. Use the generic methods below, or add the endpoints to `generator.json` and regenerate.

Each generated method is named after the endpoint's operation ID: `kv-v2-read` is `kv_v2_read`. It
takes, in order:

- the path's parameters;
- a typed request body, for an endpoint that takes one (a `Schema` model, or a Hash for an endpoint
  whose body is free-form);
- the endpoint's own query parameters, such as `jwt_oidc_callback`'s `client_nonce`, `code` and
  `state`;
- `options`, a `VaultRequestOptions` for that request, or `nil`.

It returns a `VaultResponse` whose `data` is a typed model from `Schema`. Where Vault's spec doesn't
type the response, `data` is the parsed JSON, a Hash. Each method blocks until Vault answers; there
are no asynchronous methods.

```ruby
# The engine's default mount is "kv-v2"; a dev server mounts KV version 2 at "secret".
kv = V::VaultRequestOptions.new(mount_path: "secret")

vault.secrets.kv_v2_write("myapp/config", V::Schema::KvV2WriteRequest.new(data: { "feature" => "on" }), kv)

config = vault.secrets.kv_v2_read("myapp/config", kv)
feature = config.data.data["feature"] # "on"

mounts = vault.system.mounts_list_secrets_engines
```

A path parameter that holds several segments, like `myapp/config`, is sent escaped as one, and a
`.` or `..` segment is refused. A parameter that names one thing, such as a transit key, may not
hold `/` or `\`.

A secrets engine's `mount_path` may not hold `sys`, `auth` or `identity` as a segment, in any case: those
are Vault's own APIs, and Vault Enterprise and HCP Vault take a namespace as a path prefix, so
`admin/sys` is namespace `admin`'s `sys`. Nor may a KV version 1 secret's path, which comes straight after
the mount path. If an engine really is mounted at such a path, or holds such a secret, set
`allow_reserved_mount_segments: true` in the request's options; a mount path that starts with one is
refused regardless. The generic methods below reach any path.

The generic methods reach any path, typed or not:

```ruby
raw = vault.read("sys/mounts")
vault.write("secret/data/myapp/flags", { "data" => { "beta" => true } })
keys = vault.list("secret/metadata/myapp")
vault.delete("secret/metadata/myapp/flags")
```

Their `data` is the parsed JSON. A request body is written as JSON from a Hash or a model.
`write_from_bytes` (a String, or a `SecretBuffer` whose bytes are sent without becoming a String) and
`write_from_io` send a body you've already encoded. `read_raw` returns Vault's answer unparsed, as an
`HttpTransport::Response` whose `body` you wipe.

`VaultRequestOptions` sets things for one request:

- another `token` (a `VaultTokenProvider`), or a `namespace`;
- `custom_headers` or `query_parameters` (`[name, value]` pairs);
- `mfa_credentials` or `response_wrapping_ttl` (seconds);
- `request_callbacks` and `response_callbacks`, or a `replication_forwarding_mode`;
- `mount_path` and `allow_reserved_mount_segments`, for the generated methods.

It is a `Data` object: `kv.with(namespace: "team-a")` is a copy with a change. The client's own
setters (`token=`, `namespace=`, `mfa_credentials=`, `response_wrapping_ttl=`, `custom_headers=`,
`request_callbacks=`, `response_callbacks=`, `replication_forwarding_mode=`, each with a `clear_...`)
set the same things for every later request. A request's settings win over the client's; MFA
credentials, headers and callbacks are added to them. `vault.clone` shares the connection settings
and copies the rest, so a copy can use another token.

A request callback is handed a `VaultClient::Request` before the token is added, and can add headers
to it. A response callback gets that request (still without its token) and the response.

### Wrap and unwrap a response

```ruby
wrapped = vault.secrets.kv_v2_read("myapp/config", kv.with(response_wrapping_ttl: 300))
unwrapped = vault.unwrap(wrapped.wrap_info.token, data_type: V::Schema::KvV2ReadResponse)
```

The wrapping token is protected by this client's protector as the response is read. A process with a
different key ring can't use it as it is.

### Handle errors

A request fails with `VaultResponseError` when Vault refuses it, carrying Vault's `status_code` and
`errors`. A redirect the client won't follow fails with `VaultRedirectError`. Both are an
`HttpRequestError`, which the secret cache fails with too. A request that gets no answer (connection
refused or lost, DNS, TLS) fails with `HttpRequestError` whose `status_code` is `nil`. One that
outlives `request_timeout` fails with `VaultTimeoutError`. An answer that isn't the JSON expected, or
is longer than `max_response_bytes`, fails with `HkdfGuard::InvalidDataError`.

```ruby
begin
  vault.secrets.kv_v2_read("myapp/missing", kv)
rescue V::VaultResponseError => e
  raise unless e.status_code == 404
  # No such secret.
end
```

`V::VaultClient.error_status?(error, 404)` also looks through an error's causes.

## 5. How it differs from vault-client-go

| | vault-client-go | `VaultClient` |
|---|---|---|
| Tokens | Plain strings (`SetToken(string)`) | Protected by the token protector; decrypted only into the request's head, which is wiped once sent |
| Login and wrapping tokens in responses | Strings | Protected as they're read, before parsing (`StaticVaultToken`); never a Ruby String |
| A token lookup's `data.id`, or any `data.id` equal to a token the client holds | The token | Overwritten with `*` before parsing |
| Address | Any scheme | `https`, or `http` on loopback, checked again as it connects; any other `http` needs `allow_unencrypted_http`, and `require_https` refuses both |
| CAs from the environment | `VAULT_CACERT`, `VAULT_CAPATH`, `SSL_CERT_FILE` and so on, always | Only with `allow_ca_from_environment`, and logged |
| `sys`, `auth` or `identity` in a secrets engine's mount path | Sent | Refused; after the first segment, `allow_reserved_mount_segments` allows it |
| Unix domain sockets | Yes | Yes (`unix:///path`, or `VAULT_AGENT_ADDR`) |
| Redirects | Follows one, never `https` to `http`, to any host | Refused (`VaultRedirectError`) unless `follow_redirects` is set; then one 301, 302, 307 or 308, to the address's own origin or one in `redirect_hosts`, never `https` to `http`, and never to plain `http` off loopback |
| Address with a path | Path dropped | Kept as a prefix, for Vault behind a reverse proxy |
| Free-form values | `map[string]interface{}` | Hashes sent and returned |
| Optional fields | Zero values left out (`omitempty`) | `nil` by default and left out, so `false` and `0` can be sent |
| Rate limiting | `rate.Limiter` | `VaultRateLimiter`, the same token bucket |
| Retries | Yes | Reads and deletes as vault-client-go: no answer, 412, 429, and 5xx other than 501. A write (POST, PUT, PATCH) only when the connection was never made or on 412 or 429, as it could be made twice; `VaultRetryOptions#replay_writes` changes that, except for unwrap and rewrap |
| Response size | Unlimited | At most `max_response_bytes` (16 MiB by default); a longer answer is an `InvalidDataError` |
| MFA, namespaces, replication, callbacks, TLS | Yes | Yes, as vault-client-go |
| Every request | | Sends `X-Vault-Request: true`, as the `vault` CLI does |
| Typed endpoints | All of them | The `generator.json` subset: logins and tokens, KV, cubbyhole, transit, and a few of `sys/` |

What Ruby can't wipe is below `Net::HTTP`: the socket's and OpenSSL's own buffers also see the
token.

## 6. Read secrets through the cache

`HashiCorpVaultSecretCache` is a `ProtectedReadOnlyCache` over one KV secrets engine. The first
lookup of a name reads that one secret, encrypts every key it holds under your key ring, and caches
them; later lookups are served from memory. It never lists secrets, so the token's policy needs only
`read` on the paths it reads.

```ruby
require "hkdfguard/cache/hashicorp_vault"

cache_protector = key_ring.create_protector(HkdfGuard::Cache::HashiCorpVaultSecretCache::TOKEN_PURPOSE)
cache_token = V::StaticVaultToken.protect(cache_protector, token) # or your own VaultTokenProvider

secrets = HkdfGuard::Cache::HashiCorpVaultSecretCache.new(
  "https://vault.example.com:8200", cache_token, cache_protector, key_ring,
  HkdfGuard::Cache::HashiCorpVaultSecretCacheOptions.new(mount_path: "secret")
)

password = secrets.decrypt_bytes("orders/db#password") # a SecretBuffer, or nil
begin
  password&.with_bytes { |bytes| connect(bytes) } # a copy, wiped when the block returns
ensure
  password&.close
end
```

A name is the secret's path within the engine, with the key after `#`: `orders/db#password` is the
`password` key of the secret at `orders/db`, and `orders/db` alone is its `default_key` (`value`
unless set). `HashiCorpVaultSecretCacheOptions` also takes `kv_version` (`VaultKvVersion::V2`, the
default, or `V1`), `namespace`, `timeout` (seconds per attempt, 30 by default), `retry_count`,
`retry_delay`, `tls`, `require_https` and `allow_reserved_mount_segments`. The address follows the
client's rules, without `allow_unencrypted_http`, and the cache follows no redirect. `mount_path` follows
the generated methods' rules, and so does a KV version 1 name: one with the segment `sys`, `auth` or
`identity` raises `ArgumentError` rather than reading as `nil`.

A secret that doesn't exist, or has no such key, reads as `nil`, and the miss is remembered for 30
seconds. A 404 counts as that only when it is Vault's own: an empty `errors` list, or a deleted
version's `metadata`. Any other refusal, a proxy's 404 included, raises `HttpRequestError` with the
status, and a successful answer without Vault's `data` object (for KV version 2, the `metadata`
object in it) raises `HkdfGuard::InvalidDataError` rather than reading as `nil`. A cached value is
kept until the ring retires the key it was encrypted under; build a new cache to pick up a changed
secret sooner. The cache works anywhere a protected cache does, such as [resolving configuration
templates](resolve-configuration-templates.md) or as a certificate password source.

## Regenerate from a newer spec, or for other endpoints

The `generated` folder of the gem's `lib/hkdfguard/integration/hashicorp_vault` is produced from the
gem's `generator/openapi.json`. That file is vault-client-go's spec (Vault API 1.15.0), the same one
the .NET library is generated from.

As in vault-client-go, some operations are left out, along with their schemas:

- those whose ID ends in `2`, `3` or `4`, which are alternative paths to the same endpoint;
- those whose ID starts with `enterprise-stub`.

`generator/generator.json`, beside the spec, narrows that to the endpoints HkdfGuard needs. Its
`include` list holds regular expressions matched against operation names in PascalCase, as .NET
names its methods (`"^KvV2"`, `"^AppRoleLogin$"`). Only the operations they match are generated, with
only the schemas those operations use. Each expression must match at least one operation, so a typo,
or an endpoint a newer spec has dropped, stops the generator instead of quietly generating less. To
generate everything vault-client-go does, delete the file.

To update:

1. Replace `gems/hkdfguard-integration-hashicorpvault/generator/openapi.json` with the newer spec.
   The generator doesn't fetch it. A spec read from your own Vault must use generic mount paths
   (`{kv_v2_mount_path}` and so on), as vault-client-go's does; the generator turns those into
   `VaultRequestOptions#mount_path` and needs a default for each.
2. From `hkdfguard-ruby`, run the generator:

   ```sh
   bundle exec rake vault:generate
   ```

   It rewrites only the files that changed, and deletes `.rb` files it no longer produces. To use
   other files, run `ruby gems/hkdfguard-integration-hashicorpvault/generator/generate.rb` with
   `--spec`, `--settings` or `--output`.
3. Run the tests (`bundle exec rake test:integration-hashicorpvault`). One fails whenever the
   checked-in code isn't what the spec and `generator.json` generate, so a hand edit to `generated`
   doesn't survive. Another pins the subset itself; update it when you change `generator.json` on
   purpose.

The generator may meet something it doesn't handle, such as an inline object with its own properties
or a header parameter. If it does, it stops with an error naming the operation or schema. Extend the
generator rather than editing its output.

## Run the tests against a real Vault

The client's and the cache's tests run against a fake Vault on loopback. To also run them against a
Vault dev server, which the client's tests write to under `secret/hkdfguard-client-test/`:

```sh
HKDFGUARD_TEST_VAULT_ADDR=https://127.0.0.1:8200 HKDFGUARD_TEST_VAULT_TOKEN=... \
  bundle exec rake test:integration-hashicorpvault
HKDFGUARD_TEST_VAULT_ADDR=https://127.0.0.1:8200 HKDFGUARD_TEST_VAULT_TOKEN=... \
HKDFGUARD_TEST_VAULT_SECRET_NAME='myapp/db#password' bundle exec rake test:cache-hashicorpvault
```

The address must be loopback. `HKDFGUARD_TEST_VAULT_CACERT` names the dev server's CA certificate,
when OpenSSL's default store doesn't trust it.
