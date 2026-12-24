# Security review findings

| | |
|---|---|
| Review date | 2026-12-22 |
| Branch | `feature/InitialImplementation` |
| Commit reviewed | `1cf9eac` (code identical to `654fc5f`; only `Gemfile.lock` differs) |
| Scope | All 19 gems under `gems/`, `.github/workflows`, `Rakefile`, `gemspec_helper.rb`, `scripts/`, `Gemfile.lock` |
| Result | No critical or high findings. 5 medium, 25 low |
| Second review | 2026-12-22, commit `10f125d`: see [Second review](#second-review-commit-10f125d). L1 and L12 reopened, 15 new low findings (L26–L40) |

All file paths are relative to the repository root. Line numbers refer to the commit above; re-locate by
the method or constant name if the file has changed since.

## How to use this document

- Each finding has an ID (`M1`–`M5`, `L1`–`L25`; the second review added `L26`–`L40`), the location, the defect, the fix, and a test that should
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
| M3 | Medium | Release | `push_gems.rb` accepts "already pushed" without comparing content | ☑ |
| M4 | Medium | Vault client | Followed redirect sends the token to any HTTPS host | ☑ |
| M5 | Medium | Linux loader | Executable's `DT_RPATH` is not checked | ☑ |
| L1 | Low | Crypto core | `SecretBuffer#dup` shares freed memory | ☑ |
| L2 | Low | Crypto core | `PipelineDataProtector#encrypt` doesn't wipe on early failure | ☑ |
| L3 | Low | Crypto core | `Plaintext.bytesize` makes an unwiped UTF-8 copy | ☑ |
| L4 | Low | Crypto core | `InMemoryCryptoProvider.from_dek` is public | ☑ |
| L5 | Low | Options | `HkdfGuardOptions.from_h` ignores unknown keys | ☑ |
| L6 | Low | Key ring | No fork detection | ☑ |
| L7 | Low | Linux loader | Startup-environment check falls back to mutable `ENV` | ☑ |
| L8 | Low | TrustedFile | POSIX ACLs not read on Linux | ☑ |
| L9 | Low | TrustedFile | A reader's exclusive lock blocks reads | ☑ |
| L10 | Low | TrustedFile | Windows reader leaves unwiped copies | ☐ |
| L11 | Low | Vault cache | Oversized response body not wiped | ☑ |
| L12 | Low | Caches | Secret names in logged error messages | ☑ |
| L13 | Low | Azure cache | Non-object token response raises `TypeError` | ☑ |
| L14 | Low | Vault client | Security switches read by truthiness | ☑ |
| L15 | Low | Vault client | `request_timeout` not enforced on response headers | ☑ |
| L16 | Low | Vault client | Empty path parameter accepted | ☑ |
| L17 | Low | Vault client | Duplicate `auth` member raises `NoMethodError` on json < 3 | ☑ |
| L18 | Low | Certificates | PKCS#11 `pin-value` guard only checks the query part | ☑ |
| L19 | Low | Certificates | DN case folding maps non-ASCII letters to ASCII | ☑ |
| L20 | Low | Release | `check_gems.rb` misses extensions, executables, dependencies | ☑ |
| L21 | Low | Build | `Rakefile` shell-quotes a path with `String#dump` | ☑ |
| L22 | Low | Build | Lockfile and gemspec hardening gaps | ☑ |
| L23 | Low | Release | Release workflow runs from the tagged commit's own copy | ☐ |
| L24 | Low | Vault generator | Spec strings written raw into generated comments | ☑ |
| L25 | Low | Release | Reproducibility proven in one environment only | ☑ |
| L26 | Low | Caches | Response-body wipe leaves a complete plaintext copy | ☑ |
| L27 | Low | Native, TrustedFile | Wipes that run only on `StandardError` | ☑ |
| L28 | Low | Native | Closed `NativeCryptoProvider` accepts new calls while one is in flight | ☑ |
| L29 | Low | Caches | `HttpsReader` has no deadline or size limit before the body | ☑ |
| L30 | Low | Vault client | Chunk-size line read without a cap | ☑ |
| L31 | Low | Vault client | Proxy CONNECT reply has neither the deadline nor the head cap | ☑ |
| L32 | Low | Vault client | Opaque redirect `Location` raises `NoMethodError` | ☑ |
| L33 | Low | Vault client | Empty inner path segments accepted | ☑ |
| L34 | Low | Vault client | Per-request `response_wrapping_ttl` not validated | ☑ |
| L35 | Low | Certificates | Public-key PEM in the key file escapes as `ArgumentError` | ☑ |
| L36 | Low | Certificates | `LoadedCertificate` marshals its private key in the clear | ☑ |
| L37 | Low | Options | Strict `from_h` accepts one option under two spellings | ☑ |
| L38 | Low | macOS loader | `DYLD_LIBRARY_PATH` checked by existence only | ☑ |
| L39 | Low | Release | `check_gems.rb` compares raw paths; name and platform unchecked | ☑ |
| L40 | Low | Release | `--check-published` passes when no digest is listed | ☑ |
| — | Low | Certificates | PEM-marker observation: encrypted-PEM check still bypassable | ☑ |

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

## Second review (commit `10f125d`)

| | |
|---|---|
| Review date | 2026-12-22 |
| Commit reviewed | `10f125d` (the remediation commits `a40ed50`..`10f125d` on top of `285b461`) |
| Scope | Same as the first review |
| Result | No critical, high or medium findings. 2 earlier fixes and 1 observation fix incomplete (L1, L12, PEM marker). 15 new low findings (L26–L40), 7 nits |

The other 25 remediated findings were re-read and attacked again, and hold: M1–M5, L2–L9, L11, L13–L22,
L24 and L25. L15 and L16 are fixed as written; what they leave is recorded as L30, L31 and L33. L10 reads
as fixed but has still never run on Windows, and L23 still depends on GitHub settings, so both stay open.

**Checked** has two more values in this section:

- *PoC (re-run)* — a reviewer's proof of concept reproduced it, and it was reproduced a second time
  independently.
- *PoC (reviewer)* — a reviewer's proof of concept reproduced it; the code path was then confirmed by
  reading, but the script was not run again.

As before, the scripts were temporary and are not in the repository.

### Test run at this commit

`bundle exec rake test` with the two service variables set, Ruby 3.4.13, OpenSSL 3.0.13, libhkdfguard
0.9.4. Sixteen gems and the script tests pass. Three gems fail, none because of a finding below:

- `hkdfguard-native` (7 errors) and `hkdfguard-native-interop` (4 failures): the native library returns
  status -4 (`ProviderError`). The host's `/etc/hkdfguard/policy.toml` had been rewritten by
  hkdfguard-java's provisioning script and names no `tpm.auth_groups` entry for the test service. Host
  configuration, not code.
- `hkdfguard-options-certificate` (1 failure):
  `test_a_pfx_without_a_mac_is_refused_whatever_password_is_named`
  (`gems/hkdfguard-options-certificate/test/loader_test.rb:214`) expects the M1 message "has no MAC". On
  OpenSSL 3.0.13, `OpenSSL::PKCS12.new` refuses a MAC-less file given a non-empty password before
  `Pkcs12Protection` runs, so the message is "mac verify failure". The file is refused either way. Make
  the test accept both messages, or run `check_protected` on the bytes before `OpenSSL::PKCS12.new`.

### Earlier fixes that are incomplete

**L1 (reopened) — a refused `SecretBuffer#dup` still frees the original's memory**
- **Where:** `gems/hkdfguard-abstractions/lib/hkdfguard/abstractions/secret_bytes.rb:96-99`
  (`initialize_copy`), the finalizer at 73, `Release#call` at 51-57.
- **Checked:** PoC (re-run).
- **Defect:** Ruby copies instance variables and the finalizer onto the new object before it calls
  `initialize_copy`. The half-made copy therefore carries the same `Release` when `TypeError` is raised.
  When that copy is collected, `Release#call` zeroes and frees the original's allocation. The original's
  `@pointer` is still set and `closed?` is false: `read` and `with_bytes` return freed heap, `write`,
  `wipe` and `truncate` write into it. No `close` call is involved, and the caller was told the copy was
  refused.
- **Reach:** as L1: application code or a framework helper (`deep_dup`) that dups a buffer from
  `decrypt_bytes`. The library never dups one.
- **Fix:** in `initialize_copy`, before raising, call `ObjectSpace.undefine_finalizer(self)` and set
  `@pointer = nil` and `@release = nil`. Or override `dup` and `clone` to raise before anything is
  allocated.
- **Test:** `buffer.dup` raises; after `GC.start`, the original still reads its own bytes. The existing
  "dup raises" test passes with the defect present.

**L12 (reopened) — secret names still reach logs and spans with sensitive logging off**
- **Checked:** PoC (reviewer), with the sensitive-logging flag confirmed false.
- **Where and defect:**
  1. Vault transport failures, the commonest kind.
     `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/http_transport.rb:209`
     and `:212` put `uri.path` in the `VaultTimeoutError` and `HttpRequestError` messages. They pass
     through `HashiCorpVaultSecretCache#fetch`
     (`gems/hkdfguard-cache-hashicorpvault/lib/hkdfguard/cache/hashicorp_vault.rb:134-137`) to
     `Log.operation_failed` (`gems/hkdfguard-cache/lib/hkdfguard/cache/remote_secret_cache.rb:176`).
     Logged: `hkdfguard.cache.populate failed. (…Vault request GET /v1/secret/data/payments/PROD-DB-ADMIN
     timed out after 200ms.)`
  2. `gems/hkdfguard-cache/lib/hkdfguard/cache/protected_cache.rb:40`: "An item with the name '…' has
     already been added.", logged at line 63.
  3. `FilePerSecretCache`, where the file name is the secret name: a `TrustedFile` refusal carries the
     full path, and `in_span`
     (`gems/hkdfguard-diagnostics/lib/hkdfguard/diagnostics/component_telemetry.rb:50-68`) records it as
     the status of the decrypt and populate spans (`gems/hkdfguard-cache/lib/hkdfguard/cache/loaded_secrets.rb:26, 57`).
     Span only; no logger.
- **Fix:** in `HashiCorpVaultSecretCache#read`/`fetch`, rescue the status-less `HttpRequestError` and
  `VaultTimeoutError` and re-raise through `LoggedNames.withhold(message, path)`, or have the transport
  take a loggable path. Route the other two messages through `LoggedNames` as well.
- **Test:** with sensitive logging off, a fetch from an unreachable Vault, a duplicate `add`, and an
  untrusted secret file each produce a log line and span status that don't contain the secret's name.

**PEM-marker observation (reopened) — the encrypted-PEM check is still bypassable**
- **Where:** `gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/loader.rb:16`
  (`PRIVATE_KEY_LABEL`), 168-185 (`pem_key`, `encrypted_pem?`).
- **Checked:** PoC (re-run).
- **Defect:** the label regex is stricter than OpenSSL's PEM reader, and the whole file is then handed to
  `OpenSSL::PKey.read`, which tries DER first and skips blocks it can't open. With a password configured,
  each of these loads a plaintext key:
  - a plaintext block whose label line is `-----BEGIN PRIVATE KEY----- ` (trailing space), beside an
    `ENCRYPTED PRIVATE KEY` decoy, with the wrong password;
  - a UTF-8 BOM before the plaintext block, plus a decoy;
  - a raw DER plaintext key followed by a newline and a decoy.
- **Reach:** a deliberately crafted key file in a trusted location. It defeats "a configured password
  means the key on disk is encrypted", not an attacker boundary.
- **Fix:** don't give OpenSSL the whole file. Require exactly one `ENCRYPTED PRIVATE KEY` block,
  base64-decode it, and call `OpenSSL::PKey.read(der, password)` on that alone.
- **Test:** each of the three files above raises `CryptographicError` when a password is configured.

### New low findings

#### Secret wiping

**L26 — Response-body wipe leaves a complete plaintext copy**
- **Where:** `gems/hkdfguard-cache/lib/hkdfguard/cache/secret_json_body.rb:205, 208` (`redact`:
  `json.byteslice(...)`); `gems/hkdfguard-cache/lib/hkdfguard/cache/https_reader.rb:198`
  (`body << chunk.b`); with `ArrayUtility.zero_memory`,
  `gems/hkdfguard-abstractions/lib/hkdfguard/abstractions/secret_bytes.rb:15-23`. Not from the
  remediation; the code predates it.
- **Checked:** PoC (re-run) for the mechanism: after `byteslice` of a tail, or `.b`, `zero_memory` leaves
  the other String holding every byte. PoC (reviewer) for the effect: a scan of a child process's memory
  found one copy of the secret left after `capture` (Azure, AWS) and `extract` (Google) and after
  `HttpsReader#append`, and none after `capture_keys` (Vault).
- **Defect:** `zero_memory` calls `setbyte(0, 0)` first, which gives the String its own buffer when it
  shares one, then zeroes that new buffer. A tail `byteslice` or `.b` makes the body share its buffer, so
  the wipe zeroes a fresh copy and the original, secret included, is left for the garbage collector. The
  "body is all zero" assertions pass regardless.
- **Impact:** needs memory disclosure (core dump, swap). Net::HTTP and OpenSSL buffers hold the same
  plaintext and are documented as out of reach, so exposure rises little; the documented control does
  nothing on these paths.
- **Fix:** in `redact`, copy the non-secret ranges without a Ruby substring:
  `redacted.bytesplice(redacted.bytesize, 0, json, from, length)` or through `Fiddle::Pointer`. In
  `append`, drop `.b`. Then search the other gems for `byteslice`, `[]`, `.b` or `dup` of a secret-bearing
  String before `zero_memory`.
- **Test:** hold a reference made by the same operation (or scan memory) and assert it is zero; asserting
  on the body alone cannot detect this.

**L27 — Wipes that run only on `StandardError`**
- **Where:** `gems/hkdfguard-native-interop/lib/hkdfguard/native/interop/native_binding.rb:176-187`
  (`call_out`); `gems/hkdfguard-native/lib/hkdfguard/native/native_crypto_provider_factory.rb:104-110`;
  `gems/hkdfguard-securefile/lib/hkdfguard/secure_file/trusted_file.rb:61-64` (`read_contents`).
- **Checked:** PoC (reviewer) for `call_out`; read for the other two.
- **Defect:** `Timeout.timeout` in its default form unwinds with `Timeout::ExitException`, which is not a
  `StandardError`; `Thread#kill`, `Interrupt` and `SystemExit` skip the rescue too. Arriving after the
  native call has filled the buffer, they leave decrypted output neither wiped nor closed until the
  finalizer runs. In the factory, a native ephemeral session stays open until idle eviction.
- **Fix:** track hand-over and close in `ensure` (`ensure output.close unless handed_over`) in all three.
- **Test:** a `Thread#kill` or default `Timeout.timeout` during the call leaves no unclosed output buffer.

#### Lifecycle

**L28 — A closed `NativeCryptoProvider` accepts new calls while one is in flight**
- **Where:** `gems/hkdfguard-native/lib/hkdfguard/native/native_crypto_provider.rb:166-173` (`enter`),
  `close` at 120-124.
- **Checked:** PoC (reviewer); read.
- **Defect:** `enter` tests only `@references.positive?`, never `@closed`. After `close`, any thread can
  still enter while another call holds a reference. Under steady overlapping traffic the count never
  reaches zero: the ephemeral key's native session is never released and its payload never wiped.
  `DataEncryptionKey#encrypt` and `#decrypt` rely on the provider for this check, so a retired key keeps
  encrypting. The class comment says later calls raise `ObjectDisposedError`.
- **Fix:** `next false if @closed || !@references.positive?`.
- **Test:** a call started after `close`, while another is blocked in flight, raises
  `ObjectDisposedError`.

#### HTTP limits

**L29 — `HttpsReader` has no overall deadline or size limit before the body**
- **Where:** `gems/hkdfguard-cache/lib/hkdfguard/cache/https_reader.rb:131-140, 162-169`.
- **Checked:** read.
- **Defect:** the whole-body deadline and `read_limit` start once Net::HTTP has parsed the status line
  and headers. Before that only per-read timeouts apply, and Net::HTTP caps neither header line length
  nor header count. A peer sending header bytes just inside `read_timeout` holds the fetch indefinitely
  and grows memory; other lookups of that secret wait in `SharedFetch#wait`, which has no timeout. This
  is L15 in the cache gems' reader.
- **Reach:** a TLS-authenticated store endpoint, or the environment proxy during CONNECT, misbehaving.
- **Fix:** one deadline for the whole exchange and a head cap, as the Vault transport now has
  (`Watchdog`, `HeadLimit`).

**L30 — Vault chunk-size line is read without a cap (left by L15)**
- **Where:** `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/http_transport.rb:268`
  (`http.head_budget = nil`), 288-304 (`read`).
- **Checked:** PoC (reviewer): `Transfer-Encoding: chunked` then 300 MiB with no newline,
  `max_response_bytes: 1024`, `request_timeout: 4`; resident memory went from 38 to 341 MiB before
  `VaultTimeoutError`.
- **Defect:** once the head budget is off, Net::HTTP's `readline` for a chunk-size line buffers a line
  with no LF whole. `read_limit` never sees it because no chunk is yielded. Only the watchdog bounds it,
  and with `request_timeout = 0` nothing does.
- **Fix:** keep a per-line cap in `HeadLimit#rbuf_fill` for the connection's whole life.

**L31 — Vault proxy CONNECT reply has neither the deadline nor the head cap (left by L15)**
- **Where:** same file: `http.start` at 207 connects before `exchange` creates the watchdog at 265;
  `HeadLimit` is attached in `on_connect` (104), after CONNECT.
- **Checked:** PoC (reviewer): with `request_timeout: 1`, a CONNECT reply sending one header every 0.3 s
  held the request 12.7 s.
- **Applies only when** `http_proxy` is set and Vault is not loopback. The proxy hop is plain HTTP, so
  the attacker is the proxy or anyone between client and proxy.
- **Fix:** bound the connect phase by the absolute deadline.
- **Also:** the comment at lines 231-232 says `https_proxy` is honoured. On net-http 0.6.0 only
  `http_proxy` and `no_proxy` are read.

#### Vault client input handling

All in `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/`.

**L32 — Opaque redirect `Location` raises `NoMethodError`**
- **Where:** `vault_client_options.rb:82` (`uri.hostname.downcase`), called from `vault_client.rb:415`.
- **Checked:** PoC (reviewer); read.
- **Applies only when** `follow_redirects` is true.
- **Defect:** `Location: https:evil.example` parses as an absolute URI with a nil host, passes the scheme
  checks and reaches `nil.downcase`. Nothing is sent, but callers rescuing `HttpRequestError` see an
  unrelated exception.
- **Fix:** in `redirect_target`, fail with "could not read the redirect location" when
  `location.host.to_s.empty?`.

**L33 — Empty inner path segments still accepted (left by L16)**
- **Where:** `vault_client.rb:260` (`escape_path_segment`).
- **Checked:** PoC (reviewer), client side. Vault's handling of the path was not tested.
- **Defect:** `"/"` becomes `%2F` and `"a//b"` becomes `a%2F%2Fb`; `secrets.kv_v2_read("/")` sends
  `GET /v1/kv-v2/data/%2F`. The generic methods refuse these.
- **Fix:** `raise if value.split("/", -1).any?(&:empty?)`.

**L34 — Per-request `response_wrapping_ttl` is not validated**
- **Where:** `vault_request_options.rb:68, 74` (`merge`); the client-level setter checks at
  `vault_client.rb:128-131`.
- **Checked:** PoC (reviewer); read.
- **Defect:** a negative per-request TTL replaces the client's, and `create_request` then omits
  `X-Vault-Wrap-TTL`: the response comes back unwrapped with no error. A non-numeric value raises
  `NoMethodError`. It is the application's own value, so this matters when it is bound from configuration.
- **Fix:** apply the setter's `Numeric` and `>= 0` check in `merge`.

#### Certificates and options

**L35 — A public-key PEM in the key file escapes as `ArgumentError`**
- **Where:** `gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/loader.rb:228-229`
  (`with_key`).
- **Checked:** PoC (reviewer).
- **Defect:** `check_private_key` raises `ArgumentError: private key is needed` for a public-only key.
  `load` documents `CryptographicError`, so callers rescuing `HkdfGuard::Error` miss it. Fails closed.
- **Fix:** raise `CryptographicError` unless `key.private?`.

**L36 — `LoadedCertificate` marshals its private key in the clear**
- **Where:** `gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/loaded_certificate.rb`.
- **Checked:** PoC (reviewer): `Marshal.dump(loaded)` contained the EC private scalar.
- **Defect:** `inspect` is redacted, but OpenSSL keys support `Marshal`, so the object can end up in a
  cache, session or job payload.
- **Fix:** define `marshal_dump` to raise `TypeError`.

**L37 — Strict `from_h` accepts one option under two spellings**
- **Where:** `gems/hkdfguard-options/lib/hkdfguard/options/hkdfguard_options.rb:92-102` (`each_known`).
- **Checked:** PoC (reviewer).
- **Defect:** `{"EphemeralKeyStorage" => "Native", "ephemeral_key_storage" => "Managed"}` with
  `strict: true` gives Managed, and `validate` reports nothing. The same holds for a key file's `Path` and
  `path`. Strict mode exists to stop a setting silently falling to the weaker default.
- **Fix:** track the attributes already seen; raise on a repeat in strict mode and warn otherwise.

#### macOS loader

**L38 — `DYLD_LIBRARY_PATH` is checked by existence, at one instant, in the current `ENV`**
- **Where:** `gems/hkdfguard-native-interop/lib/hkdfguard/native/interop/mac_os/loader.rb:343-356`
  (`refuse_on_library_path`), called at 65 and 73; `mac_os/system.rb:46-47`.
- **Checked:** read; nothing was run on macOS. That dyld applies `DYLD_LIBRARY_PATH` to an absolute-path
  `dlopen` is from dyld's documentation and the loader's own message.
- **Defect:**
  - The check asks only whether `dir/leaf` exists. The directories' owner and mode are not checked,
    unlike the Linux loader's `resolve_trusted` on each `LD_LIBRARY_PATH` entry.
  - Between the check and the `dlopen` at line 75 lie two signature validations, one of which may use the
    network. A file planted in that window is loaded, and its initialisers run before
    `verify_loaded_image` (77) unloads it.
  - Only the current `ENV` is read; dyld uses the values from process start. This is L7 on macOS.
- **Reach:** a `DYLD_LIBRARY_PATH` directory another local user can write.
- **Fix:** refuse a non-empty `DYLD_LIBRARY_PATH` unless each entry is absolute and every component
  passes `verify_component`; or add it to `REFUSED_DYLD_VARIABLES`.

#### Release scripts

**L39 — `check_gems.rb` compares raw paths; name and platform unchecked (left by L20)**
- **Where:** `scripts/check_gems.rb:124-133` (`check_files`), 56-62 (`shared_files`), 64-85 (`check_gem`).
- **Checked:** PoC (reviewer) with gems built by `Gem::Package.build`; read.
- **Defect:**
  1. `check_files` accepts any path matching `start_with?("lib/hkdfguard/") && end_with?(".rb")` without
     normalising. `lib/hkdfguard/../rubygems_plugin.rb` passes, and RubyGems extracts it as
     `lib/rubygems_plugin.rb`, a plugin that runs on every `gem` command. `shared_files` compares raw
     strings too, so `lib/hkdfguard/./x.rb` hides a collision.
  2. Nothing compares `spec.name` with the name the file stands for, or checks the platform. A file named
     `hkdfguard-options-0.9.4.gem` whose spec says another name and `x86_64-linux` passes.
- **Reach:** a committed gemspec change, which is what this checker is there to catch.
- **Fix:** refuse any path that isn't already clean (`path == Pathname(path).cleanpath.to_s`, no `..`,
  not absolute) and key `shared_files` on the cleaned path; assert `spec.name` equals the expected name
  and `spec.platform == Gem::Platform::RUBY`.
- **Test:** a gem with each of the three defects is reported.

**L40 — `--check-published` passes when RubyGems.org lists no comparable digest**
- **Where:** `scripts/push_gems.rb:66-69` (`published_mismatch`); used at
  `.github/workflows/release.yml:174-175`.
- **Checked:** PoC (reviewer) with the API stubbed; read. Whether the versions API omits yanked versions
  was not confirmed.
- **Defect:** the pre-check treats a nil digest as "nothing published": a version absent from the list,
  an entry with no `sha`, or one under another platform. The push path treats the same cases as failure.
  If a version can't be re-pushed but isn't listed, the `github-release` job attests and publishes, and
  the `rubygems` job then fails for good.
- **Fix:** treat an entry matching the version number with no ruby-platform digest as a problem, and
  check an endpoint that still answers for yanked versions, or document the limit.

### Nits

Not tracked individually. All seven were fixed by 2026-12-23; each is marked with the commit that fixed it.

- `gems/hkdfguard-cryptoprovider-managed/lib/hkdfguard/crypto_provider/managed/aead_session.rb:34`:
  `AeadSession.create` is still a public way to supply a DEK and a nonce source, against the comment the
  L4 fix left. *Read.* **Fixed** in `881ffc7`: `create` is a `private_class_method`, as `new` was.
- `gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/validator.rb:51, 61-62`: a
  `PKCS11:` URI in another case, or with a leading space, falls through to the generic message, which
  quotes the whole URI and its `pin-value`. *PoC (reviewer).* **Fixed** in `8dad04a`: any spelling is
  checked for a PIN first, and a wrong one gets a message that doesn't quote the URI.
- `gems/hkdfguard-cache/lib/hkdfguard/cache/https_reader.rb:149, 151`: a rejected base address is quoted
  with its userinfo. `VaultHttp.api_base` redacts the same case. *Read.* **Fixed** in `8dad04a`: quoted
  without its user info, query and fragment.
- `gems/hkdfguard-securefile/lib/hkdfguard/secure_file/unix_system.rb:49-60`: an `Errno` from `flock`
  leaves the descriptor open until GC and propagates as a raw `Errno`. *Read.* **Fixed** in `881ffc7`:
  closed, and an `IOError`. The nits pass (not yet committed) found that any other `Errno` from `open`
  still escaped raw, such as `ELOOP` for a link swapped in after the checks, whose message names the
  resolved path. It is now an `IOError` naming the path given, and every error `open` raises has no
  cause.
- `gems/hkdfguard-abstractions/lib/hkdfguard/abstractions/text.rb:23-31`: `strict_utf8` re-raises without
  `cause: nil`, so the cause quotes the offending bytes of a name. *PoC (reviewer).* **Fixed** in `8dad04a`.
- `gems/hkdfguard-cache-azurekeyvault/lib/hkdfguard/cache/azure_key_vault/credentials.rb:116`:
  `"expires_on": 1e400` from the CLI raises a raw `FloatDomainError`. Fails closed. *PoC (reviewer).*
  **Fixed** in `8dad04a`: `RangeError`, its parent, gives `AzureCredentialError`.
- `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/vault_tls_options.rb:183`:
  `OpenSSL::PKey.read(pem)` passes no passphrase, so an encrypted client key may prompt on a terminal.
  *Suspected; not run.* **Fixed** in `10ed1a5`: read with an empty passphrase, and an encrypted key is
  refused with a message pointing to a PKCS#12 key store.

### Second review: found sound

Reported by the reviewers; not independently re-checked.

- **Crypto core:** nonce, tag and budget handling; pooled cipher contexts after a tag failure; envelope
  parsing on 13 edge cases; AAD binding; fork detection in a forked child for both algorithms.
- **Linux loader:** against binaries compiled for the purpose on glibc 2.44, only the executable's
  `DT_RPATH` affects resolution, and the loader refuses each unsafe form. 6,000 mutated ELF inputs gave a
  clean result or `SecurityCheckError`. No forged `/proc/self/environ` block passed.
- **Trusted files:** on ext4, named-user and named-group ACL entries outside the trust are refused,
  masked entries pass, default ACLs are caught on the children.
- **Vault client:** twelve redirect `Location` variants reached no second host. Header, trailer and body
  stalls all end at the deadline. All 103 generated path expressions use only the two escape helpers.
- **Configuration resolver:** unchanged since the first review; tokenizer linear on adversarial input;
  no re-expansion at the default depth.
- **Workflows:** attacker-influenced values reach `run:` through `env:` only; allowed signers come from
  `origin/main`; the artifact checked is the artifact attested and pushed.

### Second review: not covered

- Windows and macOS code was again reviewed by reading only.
- The native library itself; GitHub and RubyGems settings; whether action SHAs match their tags.
- Multi-threaded races were assessed by reading and three PoCs, not by stress tests.
- OpenSSL versions other than 3.0.13, in particular one that opens a MAC-less PKCS#12 with any password,
  where `Pkcs12Protection` is the only guard.
- Real cloud stores, a real Vault server and a real PKCS#11 provider.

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
  group 1): the check now reads the blocks' labels. Reopened by the second review: still bypassable.*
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
