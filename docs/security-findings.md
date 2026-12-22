# Security review findings

| | |
|---|---|
| Review date | 2026-12-22 |
| Branch | `feature/InitialImplementation` |
| Commit reviewed | `1cf9eac` (code identical to `654fc5f`; only `Gemfile.lock` differs) |
| Scope | All 19 gems under `gems/`, `.github/workflows`, `Rakefile`, `gemspec_helper.rb`, `scripts/`, `Gemfile.lock` |
| Result | No critical or high findings. 5 medium, 25 low |

All file paths are relative to the repository root. Line numbers refer to the commit above; re-locate by
the method or constant name if the file has changed since.

## How to use this document

- Each finding has an ID (`M1`–`M5`, `L1`–`L25`), the location, the defect, the fix, and a test that should
  pass once it is fixed.
- **Checked** says how far the finding was verified:
  - *read* — the defect was confirmed by reading the code at the lines given.
  - *PoC* — a proof-of-concept script reproduced it during the review. The scripts were temporary and are
    not in the repository; the "Test" line of each finding says what to reproduce.
  - *not re-checked* — reported by a reviewer and not independently confirmed. Confirm before fixing.
- Suggested order: M1 and M2 first (they apply in default configurations), then M3–M5, then the lows.
- Tick the box in the [tracking table](#tracking-table) as each one is resolved.

## Running the tests

```sh
bundle install
bundle exec rake test                 # every gem
bundle exec rake test:native-interop  # one gem: test:<gem name without "hkdfguard-">
```

The native integration tests skip unless a provisioned service is named. On the Linux development host
they ran with:

```sh
HKDFGUARD_TEST_SERVICE=com.hkdfguard.native.linux.test \
HKDFGUARD_TEST_SERVICE_OTHER=com.hkdfguard.native.linux.test.other \
bundle exec rake test
```

Baseline at the reviewed commit, with those variables set, Ruby 3.4.13, libhkdfguard 0.9.4: 1097 runs,
0 failures, 0 errors, 24 skips (cloud stores, Vault and TPM certificate tests not configured, and tests for
other operating systems).

## Tracking table

| ID | Severity | Area | Summary | Done |
|---|---|---|---|---|
| M1 | Medium | Certificates | PKCS#12 loading doesn't match key to certificate or require protection | ☑ |
| M2 | Medium | Azure cache | Tokens and `ENV` exposed through `inspect` | ☑ |
| M3 | Medium | Release | `push_gems.rb` accepts "already pushed" without comparing content | ☐ |
| M4 | Medium | Vault client | Followed redirect sends the token to any HTTPS host | ☐ |
| M5 | Medium | Linux loader | Executable's `DT_RPATH` is not checked | ☐ |
| L1 | Low | Crypto core | `SecretBuffer#dup` shares freed memory | ☐ |
| L2 | Low | Crypto core | `PipelineDataProtector#encrypt` doesn't wipe on early failure | ☐ |
| L3 | Low | Crypto core | `Plaintext.bytesize` makes an unwiped UTF-8 copy | ☐ |
| L4 | Low | Crypto core | `InMemoryCryptoProvider.from_dek` is public | ☐ |
| L5 | Low | Options | `HkdfGuardOptions.from_h` ignores unknown keys | ☐ |
| L6 | Low | Key ring | No fork detection | ☐ |
| L7 | Low | Linux loader | Startup-environment check falls back to mutable `ENV` | ☐ |
| L8 | Low | TrustedFile | POSIX ACLs not read on Linux | ☐ |
| L9 | Low | TrustedFile | A reader's exclusive lock blocks reads | ☐ |
| L10 | Low | TrustedFile | Windows reader leaves unwiped copies | ☐ |
| L11 | Low | Vault cache | Oversized response body not wiped | ☑ |
| L12 | Low | Caches | Secret names in logged error messages | ☑ |
| L13 | Low | Azure cache | Non-object token response raises `TypeError` | ☑ |
| L14 | Low | Vault client | Security switches read by truthiness | ☐ |
| L15 | Low | Vault client | `request_timeout` not enforced on response headers | ☐ |
| L16 | Low | Vault client | Empty path parameter accepted | ☐ |
| L17 | Low | Vault client | Duplicate `auth` member raises `NoMethodError` on json < 3 | ☐ |
| L18 | Low | Certificates | PKCS#11 `pin-value` guard only checks the query part | ☑ |
| L19 | Low | Certificates | DN case folding maps non-ASCII letters to ASCII | ☑ |
| L20 | Low | Release | `check_gems.rb` misses extensions, executables, dependencies | ☐ |
| L21 | Low | Build | `Rakefile` shell-quotes a path with `String#dump` | ☐ |
| L22 | Low | Build | Lockfile and gemspec hardening gaps | ☐ |
| L23 | Low | Release | Release workflow runs from the tagged commit's own copy | ☐ |
| L24 | Low | Vault generator | Spec strings written raw into generated comments | ☐ |
| L25 | Low | Release | Reproducibility proven in one environment only | ☐ |

---

## Medium findings

### M1 — PKCS#12 loading doesn't match key to certificate or require protection

- **Where:** `gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/loader.rb:115-126`
  (`from_pkcs12`). Compare `with_key` (192-198) and `pem_key` (140-150), which do the checks.
- **Checked:** read; PoC.
- **Defect:**
  1. `certificate = store.certificate || others.first`. When no certificate in the file matches the key,
     OpenSSL returns a nil `certificate`, and the code pairs the first extra certificate with `store.key`.
     `with_key` is never called, so `certificate.check_private_key(key)` can be false. A thumbprint pin still
     passes, because it only covers the certificate.
  2. The password is passed to `OpenSSL::PKCS12.new` and nothing else is checked. A file with no MAC and
     unencrypted bags loads with any password, while `File.AllowUnprotectedPrivateKey` is false and the
     validator (`validator.rb:148-155`) has insisted on a password secret.
- **Impact:** a consumer using `private_key` directly gets a key the certificate and pin don't vouch for
  (`configure(SSLContext)` does fail later with "key values mismatch"). A PFX exported without encryption
  sits on disk with a plaintext key while configuration says it is protected.
- **Fix:**
  - When `store.key` is present, require `store.certificate` to be non-nil and go through `with_key`.
    Raise `CryptographicError` otherwise, as the docs promise for "a key that isn't the certificate's".
  - Unless `allow_unprotected_private_key` is set, reject a file with no `macData`, or whose key bag is not
    a `pkcs8ShroudedKeyBag` (walk the ASN.1 with `OpenSSL::ASN1.decode`).
- **Test:**
  - A PFX holding certificate A and an unrelated key B raises `CryptographicError`.
  - A PFX made with `openssl pkcs12 -export -nomac -keypbe NONE -certpbe NONE` raises unless
    `allow_unprotected_private_key` is true.

### M2 — Azure tokens and `ENV` exposed through `inspect`

- **Where:** `gems/hkdfguard-cache-azurekeyvault/lib/hkdfguard/cache/azure_key_vault/credentials.rb`
  - `AzureTokenCache` keeps tokens as plain Strings in `@tokens` (17-39).
  - `ManagedIdentityCredential#initialize` stores `@env = env`, which is `ENV` by default (131-137).
  - `AzureCliCredential` holds the same token cache (about line 69).
  - `gems/hkdfguard-cache-azurekeyvault/lib/hkdfguard/cache/azure_key_vault.rb` (about line 69) holds the
    credential in `@credential`.
- **Checked:** read (no `def inspect` anywhere in the Azure gem or `hkdfguard-cache`); PoC.
- **Defect:** none of these classes override `inspect`, so Ruby's default walks the instance variables.
  `cache.inspect` and `credential.inspect` print the bearer token and `IDENTITY_HEADER`; with the default
  `env: ENV`, the whole process environment. Other secret-bearing classes in the repo redact (`KeyRing`,
  `StaticVaultToken`, `SecretBuffer`, `DataEncryptionKey`).
- **Impact:** anyone who can read where an inspected object ends up (logs, an error tracker that captures
  locals, a console transcript) gets a live Key Vault token for the application's identity. The library
  does not log these objects itself.
- **Fix:**
  - Define `inspect` (and alias `to_s`) on `AzureTokenCache`, `ManagedIdentityCredential`,
    `AzureCliCredential` and `RemoteSecretCache`, returning only the class name.
  - In `ManagedIdentityCredential#initialize`, read `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` once and keep
    those two values, not the `env` object.
- **Test:** after fetching a token from a stub endpoint, `credential.inspect` and `cache.inspect` contain
  neither the token nor the identity header nor any other environment value.

### M3 — `push_gems.rb` accepts "already pushed" without comparing content

- **Where:** `scripts/push_gems.rb:33-40` (`push`), 43-52 (`push_all`).
- **Checked:** read.
- **Defect:** any `gem push` failure whose output contains "Repushing of gem versions is not allowed"
  returns `:already`, which counts as success. The local gem's SHA-256 is never compared with what
  RubyGems.org serves.
- **Impact:** no attacker is needed. A release pushes some gems and fails; the tag is deleted and
  re-created on a new commit; the re-run publishes the rest from the new commit and skips the ones already
  published from the old one. The GitHub Release assets, `SHA256SUMS` and attestations then describe files
  that differ from what `gem install` fetches. The same path hides a version published by other means.
- **Fix:** on `:already`, fetch the version's `sha` from the RubyGems versions API
  (`https://rubygems.org/api/v1/versions/<name>.json`) and compare it with the local file's SHA-256. Fail on
  a mismatch. Consider also refusing, in the release workflow's `version` job, a tag whose version already
  exists on RubyGems with different digests.
- **Test:** with the API stubbed to return a different digest, `push` returns `:failed`; with the same
  digest, `:already`.

### M4 — A followed Vault redirect sends the token to any HTTPS host

- **Where:** `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/vault_client.rb`,
  `redirect_target` (390-411) and `send_core` (365-387).
- **Checked:** read; PoC.
- **Applies only when** `follow_redirects` is true. The default is false.
- **Defect:** the checks on `Location` are the status, a one-hop limit, no https→http, and http only to
  loopback or with `allow_unencrypted_http`. Host and port are not compared with the configured address.
  A scheme-relative `//host/...` is accepted through `URI.join`.
- **Impact:** an attacker who can make one response from the configured address a 3xx (an open redirect on
  a proxy in front of Vault, a standby with a tampered `api_addr`) receives `X-Vault-Token`, `X-Vault-MFA`,
  custom headers including `Authorization`, and the request body. With a private CA in
  `server_certificate_*` or `tls.server_name` set, the other host fails certificate verification, so the
  exposure is deployments on the default trust store.
- **Note:** `gems/hkdfguard-integration-hashicorpvault/test/vault_client_redirect_test.rb` follows a
  cross-port redirect on purpose, so the current behaviour is by design. Those tests need updating.
- **Fix:** add a `redirect_hosts` allow-list defaulting to the configured host and port, and raise
  `VaultRedirectError` for anything else. At minimum, drop custom headers, `X-Vault-MFA` and the body when
  scheme, host or port differ.
- **Test:** a stub answering `307 Location: https://other-host/...` raises `VaultRedirectError` and the
  second host receives no request.

### M5 — The Linux loader does not check the executable's `DT_RPATH`

- **Where:** `gems/hkdfguard-native-interop/lib/hkdfguard/native/interop/linux/loader.rb`: `load` (51-71),
  `verify_before_loading` (265-287), `verify_dependencies` (349-372).
- **Checked:** read (no mention of RPATH or RUNPATH in the Linux loader); PoC on glibc 2.39.
- **Defect:** when glibc resolves the dependencies of a dlopened library, it searches the main
  executable's `DT_RPATH` before `LD_LIBRARY_PATH`. It does the same for later by-name `dlopen` calls from
  that library's dependency tree (tpm2-tss loads its TCTI modules that way). The loader:
  - checks only `LD_LIBRARY_PATH`, `LD_PRELOAD` and `LD_AUDIT`;
  - runs `ld.so --list libhkdfguard.so.1`, where the library is the main program, so the Ruby executable's
    RPATH is not modelled and the listing reports the system copies;
  - catches a wrongly bound `DT_NEEDED` object in the post-load check, but only after its constructors
    have run;
  - never checks runtime by-name dlopens.
- **What does not have this effect** (per the PoC): `DT_RUNPATH` on the executable, and an RPATH on the
  object calling `dlopen`. Only `DT_RPATH` on `/proc/self/exe`.
- **Impact:** a local non-root user who can create or write the RPATH directory plants
  `libtss2-esys.so.0` or a TCTI module there and runs code in the process. This applies to a relocated or
  precompiled Ruby whose build prefix was somewhere a non-root user can write, while the Ruby binary itself
  is root-owned.
- **Seen in the field:** a precompiled Ruby 3.4.13 installed by mise has
  `RPATH [/work/.build/3.4.13-x86_64_linux-yjit/package/ruby-3.4.13/lib]`. That is not exploitable where
  `/work` doesn't exist and only root can create it. Check with `readelf -d "$(which ruby)" | grep -i rpath`.
- **Fix:** in `verify_before_loading`, read `DT_RPATH` and `DT_RUNPATH` from `/proc/self/exe` (the ELF
  reader in `linux/elf.rb` already reads the dynamic section and string table). If `DT_RPATH` is present
  without `DT_RUNPATH`, split it on `:`, expand `$ORIGIN` to the verified executable directory or refuse
  it, and require each directory to pass `resolve_trusted(dir, :directory, allow_missing: true)`. A stale
  path under a root-only parent passes, which is correct.
- **Test:** with a stubbed system whose executable reports a `DT_RPATH` naming a user-writable directory,
  `load` raises `SecurityCheckError` before `open_library` is called.

---

## Low findings

### Crypto core

**L1 — `SecretBuffer#dup` shares freed memory**
- **Where:** `gems/hkdfguard-abstractions/lib/hkdfguard/abstractions/secret_bytes.rb:57-68, 89-116, 147-154`.
- **Checked:** read (no `initialize_copy`); PoC for `dup`. The concurrent-close variant is plausible only.
- **Defect:** a `dup` or `clone` shares `@pointer` and the `Release`. Closing the copy frees the memory,
  but the original's `closed?` stays false: `read` returns freed heap, `write` corrupts it. `close`,
  `read`, `write` and `wipe` are also unsynchronised.
- **Reach:** not from the library, which serialises its own buffers. Application code that dups a buffer
  from `decrypt_bytes` or shares one across threads.
- **Fix:** define `initialize_copy` to raise (or deep-copy into a new allocation); guard `close`, `read`,
  `write` and `wipe` with a per-buffer Mutex.
- **Test:** `buffer.dup` raises; or after `copy.close`, the original still reads its own bytes.

**L2 — `PipelineDataProtector#encrypt` doesn't wipe on early failure**
- **Where:** `gems/hkdfguard-cryptoprovider-managed/lib/hkdfguard/crypto_provider/managed/pipeline_data_protector.rb:78-93`.
- **Checked:** read; PoC.
- **Defect:** `Plaintext.bytesize(plaintext)` at line 82 runs before `Plaintext.consume`, and there is no
  rescue. A failure there or in the tracer leaves the caller's plaintext intact. `DataProtector#encrypt`
  and `DataEncryptionKey#encrypt` wipe on that path.
- **Fix:** add `rescue StandardError; Plaintext.wipe(plaintext); raise`.
- **Test:** an invalid UTF-16LE String raises and is zeroed afterwards.

**L3 — `Plaintext.bytesize` makes an unwiped UTF-8 copy**
- **Where:** `gems/hkdfguard-abstractions/lib/hkdfguard/abstractions/plaintext.rb:29-36`. Callers:
  `gems/hkdfguard-dataencryptionkey/lib/hkdfguard/data_encryption_key/data_protector.rb:32`,
  `.../data_encryption_key/data_encryption_key.rb:42`, `pipeline_data_protector.rb:82`,
  `gems/hkdfguard-native/lib/hkdfguard/native/native_crypto_provider.rb:74`.
- **Checked:** read.
- **Defect:** for a String not in BINARY, US-ASCII or UTF-8, `plaintext.encode(Encoding::UTF_8).bytesize`
  transcodes the whole secret into a temporary that is never zeroed. It is evaluated as an argument to
  `log_sensitive_operation` even when sensitive logging is off. On failure, Ruby's encoding error, which
  quotes the offending bytes, is recorded on the span.
- **Fix:** compute the length only when sensitive logging is on, or take it inside `consume` from the
  already-converted copy that is wiped; or zero the temporary in `bytesize`.
- **Test:** encrypting a UTF-16 String with sensitive logging off calls `encode` once (inside `consume`).

**L4 — `InMemoryCryptoProvider.from_dek` is public**
- **Where:** `gems/hkdfguard-cryptoprovider-managed/lib/hkdfguard/crypto_provider/managed/in_memory_crypto_provider.rb:22-26`;
  also the `session` reader (line 39) and `AeadSession#key` (`aead_session.rb:80`).
- **Checked:** read.
- **Defect:** it is commented "Tests only" but accepts a caller-chosen DEK and `nonce_source`; a constant
  source reuses nonces. `pipeline_data_protector.rb:11-12` states "No public API accepts one";
  `PipelineDataProtector.with_dek` was made private, this was not.
- **Fix:** `private_class_method :from_dek` (tests use `send`, as for `with_dek`); make `key` and `session`
  private or test-only.

**L5 — `HkdfGuardOptions.from_h` ignores unknown keys**
- **Where:** `gems/hkdfguard-options/lib/hkdfguard/options/hkdfguard_options.rb:78-86` (`each_known`).
- **Checked:** read.
- **Defect:** a misspelled key such as `"EphemeralKeyStorag": "Native"` is dropped, `validate!` passes, and
  the weaker default (Managed storage, 24-hour retention) applies. Misspelled *values* fail closed.
- **Note:** same behaviour as .NET's binder.
- **Fix:** a strict mode (`from_h(hash, strict: true)`) that raises, or a warning listing unknown keys.

**L6 — No fork detection in the key ring**
- **Where:** `gems/hkdfguard-dataencryptionkey/lib/hkdfguard/data_encryption_key/key_ring.rb:267-283, 428-430`;
  `gems/hkdfguard-cryptoprovider-managed/lib/hkdfguard/crypto_provider/managed/encryption_budget.rb:35-45`.
- **Checked:** read (no `fork` or `Process.pid` in either gem); the effect is from the reviewer's PoC.
- **Defect:** in a forked child the rotation thread is dead, so scheduled rotation and retirement stop,
  and each child has its own copy of the encryption budget for the same DEK.
  `docs/how-to/configure-a-rails-application.md:72-76` says to build the ring after fork; nothing enforces
  it. Nonces come from the kernel, so fork does not duplicate them.
- **Fix:** record `Process.pid` at build. In `KeyRing#current` and `InMemoryCryptoProvider#encrypt`, raise
  `InvalidOperationError` when it differs, or restart the timer and refuse to encrypt under an inherited
  managed key.

### Native interop and trusted files

**L7 — Startup-environment check falls back to mutable `ENV`**
- **Where:** `gems/hkdfguard-native-interop/lib/hkdfguard/native/interop/linux/system.rb:48-52`
  (`initial_environment`); `linux/loader.rb:190-210, 245-261`.
- **Checked:** read; PoC.
- **Defect:** `/proc/self/environ` is not immutable. `Process.setproctitle` with a long title (or `$0 =`)
  overwrites the block, and after `prctl(PR_SET_DUMPABLE, 0)` or a privilege drop the read fails and
  `initial_environment` returns nil. The loader then uses `ENV` alone, without an error.
- **Impact:** not exploitable alone; the README's claim that the check covers "the environment the process
  started with" doesn't hold in those cases.
- **Fix:** treat an unreadable `/proc/self/environ` as a failed check; capture the startup values at
  `require` time; refuse a block that doesn't parse as `NAME=value` entries.

**L8 — POSIX ACLs not read on Linux**
- **Where:** `gems/hkdfguard-securefile/lib/hkdfguard/secure_file/unix_checks.rb:92-107`;
  `unix_system.rb:18` reads ACLs on macOS only.
- **Checked:** read; PoC.
- **Defect:** a named-user or named-group ACL entry appears in `st_mode` only as the group-write bit.
  With default trust that bit is refused. With `unix_group_ids` holding the file's own group, the bit is
  accepted and the ACL grantee is never examined.
- **Test (PoC):** a directory at 0750 with `setfacl -m u:65534:rwx` passes `TrustedFile.read` when its gid
  is in `unix_group_ids`. It should be refused.
- **Fix:** on Linux, when group-write is accepted because the group is trusted, read
  `system.posix_acl_access` and `system.posix_acl_default`, and refuse entries naming a uid or gid outside
  the trust (or refuse any extended ACL).

**L9 — A reader's exclusive lock blocks `TrustedFile`**
- **Where:** `gems/hkdfguard-securefile/lib/hkdfguard/secure_file/unix_system.rb:38-48`.
- **Checked:** read; PoC with the same uid.
- **Defect:** `flock(LOCK_SH | LOCK_NB)` fails while anyone holds `LOCK_EX`, and `flock` needs only a
  read-only descriptor. Any local user who can read a file (a public certificate, a CA bundle) can make
  `TrustedFile.read` raise `IOError` for as long as they hold the lock. Availability only.
- **Fix:** drop the lock, or retry with a bounded wait and treat a held lock as non-fatal.

**L10 — Windows reader leaves unwiped copies**
- **Where:** `gems/hkdfguard-securefile/lib/hkdfguard/secure_file/windows_system.rb:38-55` (`OpenFile#read`).
- **Checked:** read only; nothing was run on Windows.
- **Defect:** `buffer << chunk[0, count]` (line 51) makes a temporary String that is never zeroed;
  `buffer.replace("".b)` (line 39) discards the caller's pre-allocated capacity, so appends reallocate; on
  the `IOError` path the wipe at line 53 is skipped.
- **Fix:** copy from the `chunk` pointer without an intermediate String (or zero it after appending), keep
  the buffer's capacity, and wipe `chunk` in an `ensure`.

### Secret caches

**L11 — Oversized Vault response body not wiped**
- **Where:** `gems/hkdfguard-cache/lib/hkdfguard/cache/secret_json_body.rb:70-80` (`read`), 83-91
  (`check_arguments`); `gems/hkdfguard-cache-hashicorpvault/lib/hkdfguard/cache/hashicorp_vault.rb:154-159`.
- **Checked:** read; PoC.
- **Defect:** `check_arguments` raises for a body of 1 MiB or more before `json` is assigned, so the
  `ensure` wipes nil. The Azure, Google and AWS callers wipe the body themselves; the Vault cache doesn't.
- **Fix:** in `SecretJsonBody.read`, wipe `body` in the `ensure` wherever it failed; add
  `ensure ArrayUtility.zero_memory(response.body)` in `HashiCorpVaultSecretCache#read`.
- **Test:** a 2xx KV response of 1 MiB + 1 byte raises `InvalidDataError` and the body String is all zero.

**L12 — Secret names in logged error messages**
- **Where:** `gems/hkdfguard-cache/lib/hkdfguard/cache/remote_secret_cache.rb:170-174` passes the exception
  to `Diagnostics::Log.operation_failed`;
  `gems/hkdfguard-diagnostics/lib/hkdfguard/diagnostics/component_telemetry.rb:54-67` records it on the span.
  Messages carrying a name: `https_reader.rb:141`, `azure_key_vault.rb:83`, `google_secret_manager.rb:91`,
  `hashicorp_vault.rb:181`, and the name-mismatch `CryptographicError`s. `credentials.rb:170-171` puts up to
  512 bytes of the identity endpoint's error body in the message.
- **Checked:** read.
- **Defect:** the stated policy is that a secret's name is logged only with sensitive logging on. Every
  failed fetch breaks it. No secret values or tokens are in these messages.
- **Fix:** keep the name out of the message unless sensitive logging is on, or carry it as an attribute
  the log layer drops.

**L13 — Non-object token response raises `TypeError`**
- **Where:** `gems/hkdfguard-cache-azurekeyvault/lib/hkdfguard/cache/azure_key_vault/credentials.rb:177-185`.
- **Checked:** read; PoC.
- **Defect:** a body such as `[1]` raises a raw `TypeError`, not `AzureCredentialError`. Fails closed.
- **Fix:** add `TypeError` to the rescue, as `AzureCliCredential#parse` has.

### Vault client

All in `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/`.

**L14 — Security switches read by truthiness**
- **Where:** `vault_tls_options.rb:97` (`insecure_skip_verify ? true : false`); `vault_client.rb:547, 407`
  (`allow_unencrypted_http`), `:401` (`follow_redirects`); `VaultClient.check` (580-597) validates none.
- **Checked:** read; PoC for `insecure_skip_verify`.
- **Defect:** `insecure_skip_verify: "false"` or `0` turns verification off. An application binding these
  from YAML or `ENV` without converting fails open. `from_environment` parses strictly and is fine.
- **Fix:** raise `ArgumentError` unless the value is exactly `true` or `false` (or nil for unset), in
  `VaultTlsOptions#settings` and `VaultClient.check`.

**L15 — `request_timeout` not enforced on response headers**
- **Where:** `http_transport.rb`: `connection` (145-161), `exchange` (170-173), `read` (177-199).
- **Checked:** read; PoC (12.0 s against a 1 s timeout, one header line every 0.3 s).
- **Defect:** the deadline is applied as Net::HTTP's per-read `read_timeout` and re-checked only between
  body chunks. Net::HTTP also sets no cap on header count or size.
- **Fix:** enforce the absolute deadline across `http.request` up to the first body chunk (a watchdog that
  closes the socket, or `Timeout.timeout(remaining)` around the header read), and cap header bytes.

**L16 — Empty path parameter accepted**
- **Where:** `vault_client.rb`: `escape_path_segment` (257-264), `escape_name_segment` (269-285).
- **Checked:** read; PoC client-side. Vault's handling of the resulting path was not tested.
- **Defect:** `secrets.transit_rotate_key("")` sends `POST /v1/transit/keys//rotate`;
  `secrets.kv_v2_read("")` sends `GET /v1/kv-v2/data/`. The generic methods refuse empty segments.
- **Fix:** reject `""` in both helpers.

**L17 — Duplicate `auth` member raises `NoMethodError` on json < 3**
- **Where:** `vault_json.rb:35` (`value[member][name] = token`).
- **Checked:** not re-checked; not reproducible on the locked json 3.3.1.
- **Defect:** the gemspec allows `json >= 2.7`. On json 2.x, `{"auth":{...},"auth":null}` would reach
  `nil[]=`. No token leaks; the body is still wiped.
- **Fix:** guard with `value[member].is_a?(Hash)`, have the scanner reject duplicate envelope members, or
  raise the dependency to `json >= 3`.

### Certificates

Both in `gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/`.

**L18 — PKCS#11 `pin-value` guard only checks the query part**
- **Where:** `validator.rb:65-75` (`pkcs11_problem`).
- **Checked:** read; PoC for the guard. Whether pkcs11-provider honours `pin-value` in the path part was
  not verified.
- **Defect:** only the text after the first `?` is examined, split on `&`.
  `pkcs11:token=t;object=o;pin-value=1234` and `pkcs11:token=t?module-name=x?pin-value=1234` both pass.
- **Fix:** split everything after `pkcs11:` on `/[;?&]/` and reject any attribute named `pin-value`, also
  after percent-decoding the name.

**L19 — DN case folding maps non-ASCII letters to ASCII**
- **Where:** `distinguished_name.rb:94` (`fold`).
- **Checked:** read; PoC.
- **Defect:** `"ı".upcase == "I"` and `"ſ".upcase == "S"`, so configured `CN=api.example.com` matches a
  certificate with `CN=apı.example.com`. Reachable only through `from_store` (`loader.rb:211-220`) with no
  thumbprint pinned and an attacker able to place a certificate in that store.
- **Fix:** fold ASCII only, or refuse to fold when a non-ASCII character upcases to ASCII. Recommend a
  thumbprint for store sources in the docs.

### Build, CI and release

**L20 — `check_gems.rb` misses extensions, executables and dependencies**
- **Where:** `scripts/check_gems.rb:54-77` (`check_gem`), 79-88 (`check_files`).
- **Checked:** read; PoC.
- **Defect:** a spec with `extensions`, `executables` and an unrelated runtime dependency passes. Line 62
  skips every dependency not starting with `hkdfguard`. `require_paths` and tar contents are unchecked.
- **Fix:** assert `extensions.empty?`, `executables.empty?`, `require_paths == ["lib"]`; compare
  non-sibling runtime dependencies with an allow-list; compare `data.tar.gz` entries with `spec.files`.

**L21 — `Rakefile` shell-quotes a path with `String#dump`**
- **Where:** `Rakefile:54`: `` `git -C #{__dir__.dump} log -1 --format=%ct` ``.
- **Checked:** read.
- **Defect:** `dump` is Ruby quoting; `$(...)` and backticks stay live in the shell. Needs a checkout
  directory with such a name and `SOURCE_DATE_EPOCH` unset. CI is not affected.
- **Fix:** `IO.popen(["git", "-C", __dir__, "log", "-1", "--format=%ct"], &:read)`.

**L22 — Lockfile and gemspec hardening gaps**
- **Checked:** read for the first two items; the rest not re-checked.
- `Gemfile.lock` has no `CHECKSUMS` section: run `bundle lock --add-checksums`.
- `gemspec_helper.rb` sets no `allowed_push_host` metadata.
- Third-party runtime ranges are open-ended (`fiddle >= 1.1`, `json >= 2.7`, `logger >= 1.6`,
  `openssl >= 3.2`).
- `spec.files` uses `Dir[...]` on the working tree, so a dirty local tree can ship untracked files.
- No `.github/dependabot.yml`, so the SHA-pinned actions will go stale.

**L23 — Release workflow runs from the tagged commit's own copy**
- **Where:** `.github/workflows/release.yml:25-36, 66-68`.
- **Checked:** not re-checked; GitHub settings can't be inspected from the repository.
- **Defect:** RubyGems trusted publishing binds repository, workflow filename and environment, not a ref.
  Anyone able to push a `v*` tag can ship a `release.yml` with its checks removed. The stops are the tag
  ruleset and required reviewers on the `github-release` and `rubygems` environments.
- **Action:** confirm both environments have required reviewers and that the tag ruleset exists; add a
  `main` ruleset requiring review for `.github/**`; document for approvers a check that the run's
  `release.yml` matches `main`'s.

**L24 — Vault generator writes spec strings raw into comments**
- **Where:** `gems/hkdfguard-integration-hashicorpvault/generator/vault_client_generator.rb:73`
  (`info.version`), `api_writer.rb:81` (`operation.path`), `model_writer.rb:42` (schema `name`).
- **Checked:** not re-checked.
- **Defect:** a newline in any of these ends the comment and injects Ruby into `lib/.../generated/*.rb`.
  Needs a tampered `openapi.json`; the injected code would show in the generated diff.
- **Fix:** pass all three through `RubyNames.comment`; validate the version against `/\A[\w.+-]+\z/`.

**L25 — Reproducibility proven in one environment only**
- **Where:** `.github/workflows/ci.yml:56-71` (`gems` job).
- **Checked:** not re-checked.
- **Defect:** the job builds twice in the same checkout and runner, and `ruby-version: "3.4"` floats, so
  the RubyGems version embedded in gem metadata is not pinned.
- **Fix:** pin the exact Ruby (`.ruby-version` says 3.4.13) and record the Ruby and RubyGems versions in
  the release notes.

---

## Observations (not findings)

- **Vault `unwrap`** doesn't check `creation_path` first, as Vault's guidance on detecting interception
  advises. `wrap_info.creation_path` is exposed, so the check is left to callers.
- **`VaultResponseError.create`** joins the server's `errors` strings into the exception message with no
  cap below `max_response_bytes` (16 MiB); `VaultHttp.read_errors` caps at 64 KiB.
- **Cached values are never refreshed**: a secret rotated in the store is served until restart or key
  retirement. Documented behaviour.
- **Azure bearer tokens** are plain Strings for their lifetime, unlike the Vault token (see M2).
- **`GoogleSecretManagerSecretCache::PROJECT`** accepts `..` as a project ID. Configuration only.
- **A PEM key file** holding a plaintext key plus the literal text `-----BEGIN ENCRYPTED PRIVATE KEY-----`
  passes the encrypted-key check in `pem_key`. Needs deliberate crafting. *Fixed with M1 (remediation
  group 1): the check now reads the blocks' labels.*
- **`FlatConfiguration#fold`** uses full-Unicode `upcase` while the AAD folds ASCII only. Fails closed.
- **Revocation** is soft-fail on macOS and Windows: only a definite revocation refuses. Documented.

## Reviewed and found sound

Reported by the reviewers; not independently re-checked.

- **Encryption:** fresh 12-byte nonces from the kernel generator per seal; 16-byte tags enforced; AES-GCM
  and ChaCha20-Poly1305 use separated keys; a value moved to another name fails authentication; strict
  canonical base64 and anchored envelope parsing; key ring locking, retirement and failed-rotation paths.
- **Fiddle binding:** all nine signatures match `hkdfguard.h`; output lengths are checked against capacity;
  outputs are wiped on error; NUL bytes and relative paths are refused before any native call.
- **Linux loader:** component-by-component path resolution refusing non-root owners and writable
  components; `ld.so --list` run by absolute path with a cleaned environment and no shell; post-load check
  through `dladdr`. The ELF parser survived 40,000 mutated inputs.
- **Caches:** `VERIFY_PEER`, hostname verification and TLS 1.2 minimum with no switch to disable them;
  no redirects followed; names validated by allow-list before any request; response size and time limits;
  the JSON scanner matched `JSON.parse` on 60,000 fuzzed inputs apart from refusing duplicate keys.
- **Vault client:** token never in a URL, header Hash, `inspect`, log or exception; header values
  validated; all 88 generated path expressions escape their parameters; `..` refused.
- **Configuration resolver:** secret values containing template syntax are not re-expanded at the default
  depth; no environment or file source; unresolvable references raise by default.
- **Certificates:** DN matching is structural on parsed RDNs; thumbprints compare at full length; no TTY
  password prompt; passwords held in `SecretBuffer`s.
- **Release:** actions pinned to full SHAs; `pull_request`, not `pull_request_target`; top-level
  `contents: read`; signed annotated tag verified against `origin/main`'s allowed signers and bound to
  `github.sha`.

## Not covered

- Windows and macOS code was reviewed by reading only; nothing was executed on those systems. The pinned
  root hash and Windows SID constants were not checked against an authoritative source.
- The native library (`libhkdfguard`) itself.
- GitHub and RubyGems settings: environments, rulesets, trusted publishers.
- Whether the action SHAs match their commented version tags, and whether locked dependency versions have
  known vulnerabilities.
- Multi-threaded races were assessed by reading the locking, not by stress tests.
- The 60+ generated Vault `schema/*.rb` models beyond their shared base class.
