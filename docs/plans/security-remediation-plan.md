# Security findings: remediation plan

This plan groups the 30 findings in [security-findings.md](../security-findings.md) (5 medium, 25 low)
into six pieces of work. Each group touches one area of the code, so it can be one pull request with one
reviewer who knows that area. Groups are ordered by their most severe finding and by whether it applies
in a default configuration.

The second review (commit `10f125d`) reopened L1, L12 and the PEM-marker observation, and added 15 low
findings (L26–L40) and 7 nits. Groups 7–13 cover those, numbered on from the first six, which are done.

## How every group is worked

- **Test first.** Each finding has a "Test" line, or a fix that implies one. Write that test, see it fail
  on the current code, then fix. The PoC scripts weren't kept, so the failing test is the reproduction.
- **Confirm before fixing** the findings marked *not re-checked*: L17, L22 (after its first two items),
  L23, L24 and L25. If one doesn't reproduce, record that in the findings document instead of changing
  code.
- **Keep the bar.** Each gem stays at 100% line and branch coverage, and RuboCop stays clean. Run the
  Linux Docker job for groups 2, 4 and 5.
- **Parity.** The port matches .NET's behaviour and messages. Where a fix changes behaviour .NET shares
  (M4, L5, L19), Ruby goes first and an issue is filed against hkdfguard-dotnet (and the Python port), so
  the ports converge on the fixed behaviour rather than drifting apart.
- **Tracking.** Tick the finding in the tracking table in the same pull request that fixes it, and add the
  fix's commit to the finding.
- **Second-review findings checked by reading only** (L27 for the factory and `TrustedFile`, L29, L38),
  and the parts a reviewer didn't run (L33 against a real Vault, L40's yanked-version behaviour, the
  `vault_tls_options.rb` nit): confirm them, as above, before fixing.

## The groups

| # | Group | Findings | Gems or files | Size | Blocks |
|---|---|---|---|---|---|
| 1 | Certificate loading | M1, L18, L19, PEM-marker observation | `hkdfguard-options-certificate` | S | — |
| 2 | Secrets leaking from caches and credentials | M2, L11, L12, L13 | `hkdfguard-cache`, `-cache-azurekeyvault`, `-cache-hashicorpvault`, `-diagnostics` | M | — |
| 3 | Release and supply chain | M3, L20, L21, L22, L23, L25 | `scripts/`, `Rakefile`, `gemspec_helper.rb`, `.github/`, `Gemfile.lock` | M | the first release |
| 4 | Vault client | M4, L14, L15, L16, L17, L24, error-message observation | `hkdfguard-integration-hashicorpvault` (and its generator) | M–L | — |
| 5 | Native loader and trusted files | M5, L7, L8, L9, L10 | `hkdfguard-native-interop`, `hkdfguard-securefile` | L | — |
| 6 | Crypto core and options | L1, L2, L3, L4, L5, L6 | `hkdfguard-abstractions`, `-cryptoprovider-managed`, `-dataencryptionkey`, `-native`, `-options` | M | — |
| 7 | Secret wiping and lifecycle | L1 (reopened), L26, L27, L28; 2 nits | `hkdfguard-abstractions`, `-cache`, `-native`, `-native-interop`, `-securefile`, `-cryptoprovider-managed` | M | — |
| 8 | Names and secrets in messages | L12 (reopened); 4 nits | `hkdfguard-cache`, `-cache-hashicorpvault`, `-cache-azurekeyvault`, `-integration-hashicorpvault`, `-diagnostics`, `-options-certificate`, `-abstractions` | M | — |
| 9 | HTTP limits | L29, L30, L31 | `hkdfguard-cache`, `-integration-hashicorpvault` | M–L | — |
| 10 | Vault client input handling | L32, L33, L34; 1 nit | `hkdfguard-integration-hashicorpvault` | S | — |
| 11 | Certificates and options | PEM marker (reopened), L35, L36, L37, failing `loader_test.rb` test | `hkdfguard-options-certificate`, `-options` | S–M | — |
| 12 | macOS loader | L38 | `hkdfguard-native-interop` | S, plus a macOS run | — |
| 13 | Release scripts | L39, L40 | `scripts/` | S–M | the first release |

S: about a day. M: two to three days. L: most of a week, with Linux and Windows testing.

Suggested order: 1 and 2 first (M1 and M2 apply by default), with 3 alongside them, since it touches no
library code and must be done before the first tag is pushed. Then 4, 5 and 6. Group 5's Windows item
(L10) waits for the CI Windows runner, which is also the first run of that code at all.

For the second review: 7 and 8 first. L1 lets code that never calls `close` read and write freed heap,
L28 lets a retired key keep encrypting, and L12 applies with default settings. Run 13 alongside them,
since, like 3, it touches no library code and must be done before the first tag. Then 9, 11, 10 and 12.
Group 12 waits for a macOS run, as L10 waits for Windows.

---

## Group 1 — Certificate loading

**Findings:** M1 (PKCS#12 key not matched to its certificate, protection not checked), L18 (`pin-value`
outside the query), L19 (DN case folding maps `ı` and `ſ` to ASCII), and the observation that a plaintext
PEM key containing the literal `ENCRYPTED PRIVATE KEY` header passes `pem_key`.

**Approach:**
- `from_pkcs12`: when the store has a key, require `store.certificate` and go through `with_key`, as the
  PEM path does. Keep the certificate-only path (no key, `require_private_key: false`) as it is.
- Protection: unless `allow_unprotected_private_key` is set, walk the PKCS#12 with `OpenSSL::ASN1` and
  require `macData` and a `pkcs8ShroudedKeyBag`. This needs fixtures made with
  `openssl pkcs12 -export -nomac -keypbe NONE -certpbe NONE`, built in the test from Ruby's OpenSSL if the
  command line is LibreSSL.
- `pkcs11_problem`: split everything after `pkcs11:` on `[;?&]`, percent-decode each attribute name, and
  refuse `pin-value`.
- `pem_key`: decide encrypted versus plaintext from the PEM block OpenSSL actually reads, not from a
  substring. For example, scan for the first `-----BEGIN ... KEY-----` line and require it to be the
  encrypted form.
- `DistinguishedName.fold`: fold ASCII letters only. Then non-ASCII letters must match exactly, which is
  stricter than .NET.

**Decided:** L19 changes matching that .NET also does (`OrdinalIgnoreCase` maps `ı` to `I`).
The recommendation is to fold ASCII only, document that a store source should pin a thumbprint, and file
the same issue upstream. The store source is only reachable through a caller's `store_reader` today, so
the risk is low either way.

**Done when:** the M1 and L18 tests from the findings pass, a crafted-header PEM is refused, and
`CN=apı.example.com` no longer matches `CN=api.example.com`.

**Status (2026-12-22): done, committed in `a40ed50`.** As built:
- `Loader#from_pkcs12` takes the file options. A store with a key must name a certificate (OpenSSL
  names the one matching the key, or none), and goes through `with_key`.
- New `Pkcs12Protection` reads the file's ASN.1 and refuses a file without `macData`, or with a
  `keyBag` in the clear (also inside a nested `safeContentsBag`). This is slightly broader than "require
  a `pkcs8ShroudedKeyBag`": a key inside `encryptedData` is accepted too. Structures it can't walk are
  refused. Fixtures are hand-built with `OpenSSL::ASN1` (`CertificateTest::HandBuiltPfx`), not the
  `openssl` command line.
- `pem_key` requires every `-----BEGIN ...PRIVATE KEY-----` label to be `ENCRYPTED PRIVATE KEY`, and at
  least one.
- `pkcs11_problem` and `DistinguishedName.fold` as planned. Subject matching is documented in the README
  and the certificate how-to.

---

## Group 2 — Secrets leaking from caches and credentials

**Findings:** M2 (Azure token, identity header and `ENV` in `inspect`), L11 (oversized Vault body not
wiped), L12 (secret names in logged error messages), L13 (`TypeError` from a non-object token response).

**Approach:**
- **Audit, then fix.** M2 is one instance of a pattern: any object holding a secret must override
  `inspect` and `to_s`. Before fixing, grep every gem for classes holding a token, password, key or
  environment, and list those without `inspect`. The findings named four (`AzureTokenCache`,
  `ManagedIdentityCredential`, `AzureCliCredential`, `RemoteSecretCache`); the Google cache's credential
  holder and `HttpsReader` are worth checking too. Add one shared test helper,
  `assert_inspect_hides(object, *secrets)`, and use it for every class found.
- `ManagedIdentityCredential`: read `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` once and keep only those.
- L11: wipe `body` in `SecretJsonBody.read`'s `ensure` whatever failed, and wipe `response.body` in
  `HashiCorpVaultSecretCache#read`.
- L12: move secret names out of exception messages and into an attribute that
  `Diagnostics::Log.operation_failed` records only with sensitive logging on. This touches messages in
  four caches and `https_reader.rb`, so update their pinned-message tests together. Cap or drop the 512
  bytes of identity-endpoint error body in `credentials.rb`.
- L13: add `TypeError` to the rescue in the managed identity parser.

**Watch for:** L12 changes messages that .NET's tests pin word for word. Check whether .NET puts the name
in the message. If it does, file it upstream as well, and keep Ruby's wording otherwise the same.

**Done when:** the M2 and L11 tests from the findings pass, the inspect audit's list is in the pull
request with a test per class, and a failed fetch logged with sensitive logging off contains no secret
name.

**Status (2026-12-22): done, committed in `5a02a83`.** As built:
- **Inspect audit.** Every cache and credential was built with planted secrets (a token, the identity
  header, another environment variable, a secret's name and value), used once so its token and value
  were cached, then searched with `inspect` and `to_s`, ignoring case. These leaked, and now show only
  the class name (`AzureTokenCache` also shows how many scopes it holds):

  | Class | Leaked | Fixed in |
  |---|---|---|
  | `ManagedIdentityCredential` | token, `IDENTITY_HEADER`, the whole `ENV` | its own `inspect`; keeps only its two variables, read once |
  | `AzureTokenCache` | tokens | its own `inspect` |
  | `AzureCliCredential` | token | its own `inspect` |
  | `AzureKeyVaultSecretCache` | through its credential, plus names | `RemoteSecretCache#inspect` |
  | `GoogleSecretManagerSecretCache` | names (its credential is the caller's) | `RemoteSecretCache#inspect` |
  | Any `ProtectedCacheBase` (`ProtectedCache`, a remote cache's store, the resolver's store) | names | `ProtectedCacheBase#inspect` |
  | `JsonSecretsFileReadOnlyCache`, `FilePerSecretCache` | names, once loaded | their own `inspect` |

  Already sound: `HttpsReader`, `AwsSecretsManagerSecretCache` (the SDK's credentials hide the secret
  key), `HashiCorpVaultSecretCache` (`StaticVaultToken` redacts), `KeyRing`, `ProtectedConfiguration`,
  `ResolvingProtectedCacheCollection` and `ProtectedCacheValueProvider` (once what they wrap redacts).
  `FlatConfiguration` shows the configuration document it was given, as a Hash would; left as it is.
  The shared assertion is `assert_inspect_hides(object, *secrets)` in `test/support/helper.rb`.
- **L11.** `SecretJsonBody.read` wipes the body whatever failed, including a body refused for its
  length. `HashiCorpVaultSecretCache#read` also wipes `response.body` in an `ensure`.
- **L12.** New `Cache::LoggedNames`. With sensitive logging off, a fetch's error says "a secret"
  instead of the name. The store's own error text has the name replaced with `[name withheld]`. The
  `HttpsReader` failure leaves the path out. Covered: refusals and answers for another secret
  (Key Vault, Secret Manager, Secrets Manager), Vault's refusal, Secret Manager's CRC32C error, and
  `HttpsReader`'s transport failure. With sensitive logging on, messages are as before. Withholding
  replaces the name wherever it appears, ignoring case, so a short name can also blank an ordinary
  word in the store's text ("permission [name withheld]"). That errs toward hiding.
  Not changed:
  - The identity endpoint's error body (capped at 512 bytes; it holds no secret name).
  - `SecretJsonBody`'s duplicate-property message (a key inside the payload, not the secret's name).
  - The JSON file cache's "names a secret '../item'" (a name the file holds that can't be a secret's).
  - Errors from the AWS SDK itself.
- **L13.** `TypeError` added to the managed identity parser's rescue.

---

## Group 3 — Release and supply chain

**Findings:** M3 (`push_gems.rb` treats "already pushed" as success without comparing content), L20
(`check_gems.rb` gaps), L21 (`Rakefile` quoting), L22 (lockfile checksums, `allowed_push_host`, open
dependency ranges, `spec.files` from the working tree, Dependabot), L23 (the release runs the tagged
commit's own workflow), L25 (reproducibility shown in one environment).

**Approach:**
- M3: on `:already`, fetch `https://rubygems.org/api/v1/versions/<name>.json`, find the version's `sha`,
  and compare it with the local file's SHA-256. A mismatch is `:failed`. Inject the HTTP fetch so it's
  tested offline. Also refuse a tag, in the `version` job, whose version already exists on RubyGems with
  different digests.
- L20: in `check_gems.rb`, assert no `extensions` or `executables`, `require_paths == ["lib"]`, the
  `data.tar.gz` entries equal to `spec.files`, and third-party runtime dependencies against an allow-list
  kept in the script.
- L21: `IO.popen(["git", "-C", __dir__, ...])`.
- L22:
  - Run `bundle lock --add-checksums`.
  - Set `allowed_push_host` to `https://rubygems.org` in `gemspec_helper.rb`, and have `check_gems.rb`
    assert it.
  - Build `spec.files` from `git ls-files` (failing outside a checkout) rather than `Dir[...]`.
  - Add `.github/dependabot.yml` for `github-actions` and `bundler`.
  - Bound the open dependency ranges with a major-version upper limit (`< 4` and so on).
- L25: pin `ruby-version` to `.ruby-version` (3.4.13) in the `gems` and `build` jobs, and build the second
  copy in a fresh checkout on another runner, comparing the two uploads.
- L23 is settings rather than code. Confirm the `v*` tag ruleset and required reviewers on both
  environments exist, and add a `main` ruleset requiring review for `.github/**`. In the release section
  of the README, add a step for approvers: compare the run's `release.yml` with `main`'s before approving.

**Done when:** `push` returns `:failed` on a digest mismatch (stubbed), `check_gems.rb` rejects a gem with
an extension, executable or unlisted dependency, two independent builds match, and the settings in L23
are confirmed. Do this group before pushing the first `v*` tag.

**Status (2026-12-22): code done, committed in `89f141e`; L23's settings still need action.** As built:
- **M3.** `push` takes the `gem push` runner and the versions lookup as arguments, so it's tested
  offline. On "Repushing ... not allowed" it returns `:already` only when RubyGems.org's `sha` for that
  version (ruby platform) equals the local file's SHA-256. A different digest, or no such version
  listed, is `:failed`. I confirmed that the API's `sha` is the `.gem` file's SHA-256 (`fiddle` 1.1.9).
  The release's `build` job now also runs `push_gems.rb --check-published pkg` after the checks, so a
  version already on RubyGems.org as other bytes stops the release before anything is attested.
  (The planned check in the `version` job needs the built gems, so it runs in `build`.) As of
  2026-12-22, none of the 19 names is on RubyGems.org.
- **L20.** `check_gems.rb` now refuses:
  - extensions and executables;
  - a `require_paths` other than `["lib"]`;
  - a third-party dependency missing from `THIRD_PARTY` or stating another range;
  - a missing or different `allowed_push_host`;
  - any difference between the `data.tar.gz` entries and `spec.files`.
- **L21.** `IO.popen(["git", "-C", __dir__, ...])`.
- **L22.**
  - `Gemfile.lock` has a `CHECKSUMS` section: every remote gem, every platform. No locked version
    changed.
  - `allowed_push_host` is `https://rubygems.org`.
  - `spec.files` comes from `git ls-files` and raises outside a checkout. The file lists are identical
    to the old glob's for all 19 gems.
  - The ranges are bounded below the next major: `fiddle`/`logger` `< 2`, `json` `< 4` (3.3.1 is
    locked), `openssl` `< 5` (4.1.0 is locked).
  - `.github/dependabot.yml` covers actions, and the lockfile only, for Bundler.
- **L25.** `ruby-version: .ruby-version` in CI's `gems` job and the release's `build` and `rubygems`
  jobs. CI builds on Linux and macOS, each from its own checkout, and a `gems-match` job compares their
  SHA-256 lists. Locally, a macOS build and a `ruby:3.4.13` Linux container build matched byte for byte.
  Release notes now open with the Ruby and RubyGems versions.
- **Tests.** New `test/scripts/` (12 tests) for both scripts, run by `rake test:scripts`, `rake test`
  and CI.
- **L23: read on 2026-12-22 through the public API; not ticked.**
  - The `v*` tag ruleset ("Version Tag Rules") is active: it restricts creation, update and deletion,
    blocks force-pushes, and requires signatures.
  - **There are no environments.** `github-release` and `rubygems` don't exist. GitHub creates a
    missing environment with no protection rules when a workflow first uses it, so a tag pushed now
    would publish with no approval. Create both, restricted to `v*` tags and with required reviewers,
    before the first tag.
  - The `main` rulesets require a pull request with 0 approvals and code-owner review, but the
    repository has no `CODEOWNERS`, so a change to `.github/**` needs no review. Add
    `.github/CODEOWNERS` with `/.github/` owned by the release owners. With one maintainer, an
    approval requirement can't be met by the author, so decide whether a second reviewer, or
    bypass for the owner, is the policy.
  - The approver check is in the README under "Building and releasing".

---

## Group 4 — Vault client

**Findings:** M4 (a followed redirect sends the token to any HTTPS host), L14 (security switches read by
truthiness), L15 (`request_timeout` not enforced while reading headers), L16 (empty path parameters), L17
(duplicate `auth` member on json < 3), L24 (generator writes spec strings raw into comments), and the
observation that `VaultResponseError.create` doesn't cap the server's error text.

**Approach:**
- M4: add `redirect_hosts`, defaulting to the configured scheme, host and port. Refuse anything else with
  `VaultRedirectError` before sending. Update `vault_client_redirect_test.rb`, whose cross-host case is
  currently a deliberate pass.
- L14: accept only `true`, `false` or `nil` for `insecure_skip_verify`, `allow_unencrypted_http` and
  `follow_redirects`, in `VaultTlsOptions#settings` and `VaultClient.check`.
- L15: an absolute deadline from request start to the first body byte (a watchdog thread that closes the
  socket is safer than `Timeout.timeout` around Net::HTTP), and a cap on total header bytes.
- L16: refuse `""` in `escape_path_segment` and `escape_name_segment`.
- L17: guard `value[member].is_a?(Hash)` and raise the gemspec to `json >= 3` (pairs with L22's ranges).
- L24: route `info.version`, `operation.path` and schema names through `RubyNames.comment`, validate the
  version, regenerate, and confirm the generated diff is empty.
- Cap the joined `errors` text at `VaultHttp.read_errors`'s 64 KiB.

**Decided (2026-12-22):** the allow-list, on by default, and an upstream issue (see Decisions, row 2).
M4 changes behaviour .NET shares: its `VaultClient.Requests.cs` makes the same checks and no host check.

**Done when:** the M4 test from the findings passes, `"false"` raises for each switch, the header-trickle
test finishes within the timeout plus a margin, and the generator's regeneration test passes.

**Status (2026-12-22): done, committed in `05fe12c`.** As built:
- **M4.** `VaultClientOptions#redirect_hosts` (default `[]`) lists other origins, each
  `scheme://host[:port]` and nothing more; anything else raises `ArgumentError` when the client is
  made. A redirect may go to the configured address's origin (scheme, host and port, compared without
  case) or one listed there. Any other target raises `VaultRedirectError` before anything is sent to
  it. The test covers another port, a scheme-relative `Location` and `localhost` for `127.0.0.1`, and
  checks that the other server received nothing. The old two-hop test crossed ports, so it now lists
  the second server.
- **L14.** `allow_unencrypted_http`, `follow_redirects`, `enforce_read_your_writes_consistency` and
  `VaultTlsOptions#insecure_skip_verify` must be `true`, `false` or `nil`. `"false"` or `0` raises
  `ArgumentError` naming the switch and the class it got.
- **L15.** A watchdog thread waits for the request's deadline and shuts the socket down
  (`shutdown(SHUT_RDWR)`, not `Timeout.timeout`). The status line and headers are capped at 64 KiB,
  counted as the socket buffer fills, so one endless line is refused too. One thing found on the way:
  after the socket is shut, Net::HTTP reads the headers with EOF ignored and returns the partial
  response as complete (a 200 with half its headers). So the client checks whether the watchdog fired
  after reading, wipes the body and raises `VaultTimeoutError`. Timeout messages no longer carry a
  "(detail)" suffix. Headers trickled in one byte at a time with a 0.5 s timeout now fail in under
  1.5 s.
- **L16.** `escape_path_segment` and `escape_name_segment` refuse `""` and `nil`.
- **L17.** The token reader raises `InvalidDataError` when `auth` or `wrap_info` isn't an object.
  The json range stays `>= 2.7, < 4`. json 3 already refuses duplicate keys, so the test stubs the
  parser to reach the guard.
- **L24.** The generator refuses a spec version outside `[\w.+-]*` and writes paths and schema names
  through `RubyNames.comment`. `rake vault:generate` rewrote all 81 files with no diff.
- **Error text.** `VaultResponseError`'s message cuts the joined errors at 64 KiB and adds
  "... (N more bytes, in errors)". `errors` keeps them all.
- To satisfy RuboCop's class length, the option checks moved from `VaultClient` to
  `VaultClientOptions`, and the redirect `Location` parsing moved to `VaultHttp.redirect_location`.
- Checks: each new test fails on the old code. The Vault gem is at 100% line and branch coverage
  (194 runs). The full `rake test` passes. Both Vault gems pass on Ruby 3.3.14 in Docker.
- Still to do: file M4 upstream.

---

## Group 5 — Native loader and trusted files

**Findings:** M5 (the executable's `DT_RPATH` not checked), L7 (startup-environment check falls back to
`ENV`), L8 (Linux POSIX ACLs not read), L9 (a reader's exclusive lock blocks `TrustedFile`), L10
(Windows reader leaves unwiped copies).

**Approach:**
- M5: read `DT_RPATH` and `DT_RUNPATH` of `/proc/self/exe` with the existing `linux/elf.rb`. With
  `DT_RPATH` and no `DT_RUNPATH`, check each directory with `resolve_trusted(dir, :directory,
  allow_missing: true)`, and refuse `$ORIGIN` unless it expands to the verified executable directory. Test
  with a stubbed system first, then in Docker with a Ruby built with an RPATH, to confirm against real
  glibc.
- L7: capture the startup environment when the gem is required. Treat an unreadable or unparseable
  `/proc/self/environ` as a failed check, not a fallback. Correct the README's claim if any path still
  falls back.
- L8: on Linux, when group write is accepted only because the group is trusted, read
  `system.posix_acl_access` (and `_default` for directories) and refuse named entries outside the trust.
  Reading the xattr needs a Fiddle call to `getxattr`, so it goes in `unix_system.rb` behind the existing
  system seam.
- L9: a bounded retry (for example 10 × 50 ms), then a clear `IOError`. Keep the shared lock, since it
  guards against a writer that does take the lock.
- L10: copy from the `chunk` pointer without an intermediate String, keep the caller's capacity, and
  wipe in `ensure`. This can't be verified until the Windows CI runner runs, so do it in the same pull
  request that fixes whatever that first Windows run turns up.

**Done when:** the M5 stub test passes and the Docker RPATH case is refused; the L8 `setfacl` case is
refused in Docker; Windows CI is green with the L10 change.

**Status (2026-12-22): done, committed in `7974f9e`; L10 waits on a Windows CI run.** As built:
- **M5.** `Elf.read_dynamic` reads DT_NEEDED, DT_RPATH and DT_RUNPATH; `read_needed` is built on it.
  Before anything is listed or opened, `Loader#verify_executable_search_path` reads `/proc/self/exe`.
  With DT_RPATH and no DT_RUNPATH, each entry must pass `resolve_trusted(dir, :directory,
  allow_missing: true)`. `$ORIGIN` and `${ORIGIN}` are replaced with the directory
  `readlink(/proc/self/exe)` names, and that path is checked like any other; if the link can't be read,
  the load is refused. An empty entry (the working directory), a relative entry, and `$LIB` or
  `$PLATFORM` are refused. Checked in Docker on `ruby:3.4`, whose Ruby has DT_RUNPATH
  `/usr/local/lib`, using a copy given DT_RPATH with `patchelf --force-rpath`:
  - `/home/tester/evil` (user-owned) is refused before anything is opened;
  - `/work-missing/.build/lib` (missing, under root-only `/`) is accepted;
  - `$ORIGIN/../../usr/local/lib` is accepted;
  - `$ORIGIN/lib` on a copy in `/tmp` is refused.
- **L7.** `Linux::System::STARTUP_ENVIRONMENT` reads `/proc/self/environ` when the gem is required.
  `initial_environment` reads it again only if that failed. `Loader#startup_environment` refuses two
  kinds of block:
  - none at all, so there's no fallback to `ENV` any more;
  - one that isn't NUL-terminated `NAME=value` entries, such as an empty entry, an entry with no name,
    or a missing final NUL. That is what an overwritten block leaves.

  `read_environment` and `listing_environment` take its entries. The README now says to require the
  gems before changing the process title. I couldn't reproduce the overwrite with Ruby 3.4's
  `Process.setproctitle` in Docker: `/proc/self/environ` still read correctly afterwards. So the
  refusal is covered by unit tests only.
- **L8.** `UnixSystem#status` on Linux reads `system.posix_acl_access` with `lgetxattr` (Fiddle), and
  only when the group write bit is set: without it, the mask can't grant write.
  - `PosixAcl.write_grants` parses the attribute into the `AclWriteGrant`s `UnixChecks` already checks
    on macOS: named user and group entries whose own write bit and the mask's are both set. An
    attribute it can't parse raises `IOError`.
  - A missing attribute (ENODATA) or a file system without ACLs (EOPNOTSUPP) means the mode bits are
    everything.
  - The default ACL isn't read. It grants no write on the directory itself, and whatever is later
    created under it is checked through its own access ACL.
  - The refusal now reads "(remove it with chmod -a on macOS, setfacl -x on Linux)".
  - Checked in Docker as a non-root user: a 0770 folder whose group is trusted passes. After
    `setfacl -m u:65534:rwx` it's refused; on the old code that case was read. After
    `setfacl -m m::rx` it passes again.
- **L9.** `UnixSystem#open` tries the shared lock `LOCK_ATTEMPTS` (10) times, `LOCK_INTERVAL`
  (0.05 s) apart, then raises the same `IOError` as before. A lock held for longer still refuses: that
  keeps a cooperating writer's half-written file from being read, so the availability finding is
  narrowed to a lock held past half a second.
- **L10.** `OpenFile#read` keeps an empty buffer (and its capacity) instead of replacing it; a
  non-empty one is zeroed first. Each `chunk[0, count]` String is zeroed after it is appended, and
  `chunk` is zeroed in an `ensure`, so it is also wiped when `ReadFile` fails. This runs only on
  Windows and hasn't been run yet. Tick L10 once the `windows-latest` CI job passes the securefile
  suite.
- Checks: each new test fails on the old code. Both gems are at 100% line and branch coverage
  (native-interop 163 runs, securefile 61). The full `rake test` passes, and both gems pass on Linux
  (`ruby:3.4`, as a non-root user). `posix_acl.rb` is a new file: the gemspec lists `git ls-files`, so it
  is in a built gem only once committed.

---

## Group 6 — Crypto core and options

**Findings:** L1 (`SecretBuffer#dup` shares freed memory), L2 (`PipelineDataProtector#encrypt` doesn't
wipe on early failure), L3 (`Plaintext.bytesize` makes an unwiped UTF-8 copy), L4
(`InMemoryCryptoProvider.from_dek` is public), L5 (`from_h` ignores unknown keys), L6 (no fork detection).

**Approach:**
- L1: `initialize_copy` raises (a SecretBuffer has one owner), and a per-buffer Mutex around `close`,
  `read`, `write` and `wipe`. Measure the encrypt path before and after: these sit on every call.
- L2 and L3 together: compute the length inside `Plaintext.consume` from the copy it already wipes, and
  only when sensitive logging is on. Add the `rescue ... wipe ... raise` to `PipelineDataProtector#encrypt`.
- L4: `private_class_method :from_dek`; make `session` and `AeadSession#key` private, and update the tests
  that use them to go through `send`.
- L5: `from_h(hash, strict: false)`; strict raises `ArgumentError` naming the unknown keys, and
  non-strict logs a warning through the ring's logger. The Rails how-to uses strict.
- L6: record `Process.pid` when the ring and each managed provider are built. On a different pid,
  `KeyRing#current` and managed `encrypt` raise `InvalidOperationError`, saying to build the ring after
  fork. Decrypt stays allowed.

**Decided (2026-12-22):** L5 strict is opt-in, with a warning, and strict in every example; L6 refuses
after a fork (see Decisions, rows 3 and 4).

**Done when:** `buffer.dup` raises; an invalid UTF-16LE String is zeroed after a failed encrypt; a UTF-16
encrypt with sensitive logging off transcodes once; a misspelled key raises under strict; encrypting in a
forked child raises.

**Status (2026-12-22): done, not yet committed.** As built:
- **L1.** `SecretBuffer#initialize_copy` raises `TypeError`, so `dup` and `clone` are refused. A per-buffer
  Mutex covers `read`, `write`, `truncate`, `wipe` and `close`; a test shows `close` waiting for a read
  that is in progress. `#pointer`, for a native call, stays the caller's to serialise. On a managed
  protector, encrypt took about 8 µs for a String and 9 µs for a `SecretBuffer` before, and 7 µs and
  9 µs after, so the lock costs nothing measurable.
- **L2 and L3.** `ComponentTelemetry#log_sensitive_operation` takes a block for details that cost
  something to work out, and runs it only when the event is added. `PipelineDataProtector`,
  `DataProtector` and `DataEncryptionKey` pass the plaintext length that way, so with sensitive logging
  off a UTF-16 plaintext is converted once, inside `Plaintext.consume`.
  - `Plaintext.bytesize` wipes the copy it converts.
  - A conversion error becomes `ArgumentError` naming only the encoding, raised with `cause: nil`.
    Ruby's own error quotes the bytes it stopped at, and a span records the message and its cause.
  - `PipelineDataProtector#encrypt` wipes the plaintext on a failure before `consume`.
  - The native provider and `ProtectedCache` already computed the length only where it's needed, and
    wipe on failure.
- **L4.** `InMemoryCryptoProvider.from_dek` is a `private_class_method`, and `#session` and
  `AeadSession#key` are private. Tests and `test/support/secrets.rb` use `send`.
- **L5.** `HkdfGuardOptions.from_h(hash, strict: false, logger: nil)` collects unknown keys by their
  configuration path (`KeyFiles:1:Pth`).
  - With `strict`, it raises `ArgumentError` naming them.
  - Without it, it ignores them after a warning: through `logger` as `Diagnostics::Log` event 100
    (`unknown_options_ignored`, Ruby only, since .NET has no such event), or `Kernel#warn`.
  - Bare pairs (`from_h(service_name: "svc")`), which Ruby now passes as keywords, still work. Passing
    both a Hash and bare pairs raises.
  - The Rails how-to uses `strict: true` throughout.
- **L6.** `EncryptionBudget` and `KeyRing` record `Process.pid` when built.
  - `EncryptionBudget#consume` raises `InvalidOperationError` in another process. That covers every
    managed encrypt, including `PipelineDataProtector`.
  - `KeyRing#current` raises in another process. That covers rings of native keys, whose budget is the
    native library's.
  - Decryption and `get` still work.
  - Tested by stubbing `Process.pid`, and with a real `fork`: the child decrypts, and its encrypt
    raises.
- **Found on the way: a test class that couldn't fail.** `HkdfGuardOptionsTest` defined a helper named
  `failures`, which replaced `Minitest::Test#failures`, where Minitest records a test's errors and
  failed assertions. Every error and failed assertion in that class went into the helper's return
  value, so the class always passed. Renamed to `validation_failures`, it showed only the two failures
  this group's change had caused (since fixed), so nothing older was hidden. `test/support/helper.rb`
  now raises when any test class defines one of Minitest's result methods. Nothing else in the repo
  did.
- Checks: each new test fails on the old code. The five changed gems are at 100% line and branch
  coverage. The full `rake test` passes, and RuboCop is clean.

---

## Group 7 — Secret wiping and lifecycle

**Findings:** L1 reopened (a refused `SecretBuffer#dup` still frees the original's memory), L26
(response-body wipe leaves a complete plaintext copy), L27 (wipes that run only on `StandardError`), L28
(a closed `NativeCryptoProvider` accepts new calls while one is in flight). Nits: `AeadSession.create` is
still a public way to supply a DEK and nonce source; an `Errno` from `flock` in `unix_system.rb` leaves
the descriptor open and propagates raw.

**Approach:**
- L1: in `initialize_copy`, before raising, `ObjectSpace.undefine_finalizer(self)` and set `@pointer` and
  `@release` to nil, so the half-made copy owns nothing. The test must `GC.start` after the refused `dup`
  and then read the original. The existing "dup raises" test passes with the defect present.
- L26: `zero_memory` can't reach a buffer another String shares, so fix the call sites.
  - `SecretJsonBody.redact`: append the non-secret ranges with `bytesplice` (or through
    `Fiddle::Pointer`), not `byteslice`.
  - `HttpsReader#append`: drop `.b` and append the chunk itself.
  - Search every gem for `byteslice`, `[]`, `.b` or `dup` of a secret-bearing String before
    `zero_memory`, and fix or list each one.
  - Tests hold a reference made by the same operation and assert it's zeroed. A test on the body alone
    can't detect this.
- L27: in `NativeBinding#call_out`, the native provider factory and `TrustedFile#read_contents`, track
  hand-over and close in `ensure` (`ensure output.close unless handed_over`). Test with `Thread#kill` and
  a default `Timeout.timeout` during the call.
- L28: `enter` refuses when `@closed` too (`next false if @closed || !@references.positive?`). Test a
  call that starts after `close` while another is blocked in flight.
- Nits: make `AeadSession.create` private (tests use `send`, as for L4). In `unix_system.rb`, close the
  descriptor when `flock` raises and wrap the `Errno` in the library's error.

**Done when:** each finding's test passes, and the search for L26's pattern is recorded in the findings
document with its result.

**Status (2026-12-22): done.** The findings and nits were committed in `881ffc7`; the L26 sweep's sites
are not yet committed. As built:
- **L1.** `SecretBuffer#dup` and `#clone` are overridden to raise before Ruby allocates a copy.
  `initialize_copy` stays as a backstop for `Kernel#dup` bound past them: it undefines the copy's
  finalizer and clears its `@pointer`, `@release` and `@lock` before raising. The new test makes 200
  refused copies, runs `GC.start`, and reads the original. On the old code it read freed heap.
- **L28.** `enter` refuses when `@closed`. Tested by a call made from inside an in-flight call after
  `close`. On the old code it reached the native library.
- **L27.** `NativeBinding#call_out`, `create_native_ephemeral` and `TrustedFile#read_contents` close or
  wipe in `ensure` unless the result is handed over. `complete` no longer closes the output itself. The
  same change was made at three other sites that used the pattern: `AeadSession.create`,
  `PipelineDataProtector#setup` and `HttpsReader#read`. Tested with `Thread#kill`, and for `call_out`
  also with a default `Timeout.timeout`.
- **L26.** `SecretJsonBody.redact` builds the redacted body with `bytesplice` straight from the body, in
  the body's encoding. `HttpsReader#append` appends the chunk itself, relabelled in place when it isn't
  binary, not `chunk.b`. The tests use a new `test/support/heap_scan.rb`, which turns the collector off,
  runs the code, and counts the heap objects (hidden shared roots included) that still hold a random
  secret. `test/support/fakes.rb`'s `FakeKey#decrypt` now wipes its `cipher.update` output, which it
  had left for the scan to find.
  - What the scan showed: a tail substring shares the body only when the tail is too long to embed. So
    the old `redact` leaked only when the secret value was followed by more than a few dozen bytes.
- **Nits.** `AeadSession.create` is a `private_class_method`; `InMemoryCryptoProvider` and
  `PipelineDataProtector` call it with `send`. `UnixSystem#open` closes the file whenever it doesn't
  return it locked. An `Errno` from `flock` becomes `IOError` "Could not lock '…' (errno N)."
- Checks: each new test fails on the old code. Every gem is at 100% line and branch coverage, and
  RuboCop is clean.

**The L26 sweep.** Every `zero_memory` call site was audited, and the suspect ones verified by script on
Ruby 3.4.13. The embed limit is 615 bytes, so 32-byte keys and ordinary Vault tokens are never shared.
Wiping both Strings doesn't help: both point at a hidden root that neither wipe reaches. Defects found,
all fixed as the third column says:

| Site | Shares through | Fix |
|---|---|---|
| `vault_client.rb:217` | `io.read.to_s.b` | `io.read(nil, String.new(encoding: Encoding::BINARY))` |
| `vault_client.rb:247` | `JSON.generate(body).b` (secret write payloads) | `force_encoding` in place |
| `vault_json.rb:45` | `JSON.parse(body)` leaves the body shared (json 3.3.1) | No copy-based fix. Zero the shared buffer through Fiddle *before* `setbyte`, as an opt-in `zero_memory(s, shared: true)` for buffers the library built |
| `http_transport.rb:297, 323` | `chunk.byteslice(0, wanted)` with `wanted` ≥ the chunk | Use the chunk itself when it fits |
| Resolver `:82`, reader `:88`, via `Text.utf8_of` | `text.b` on the caller's String | `force_encoding` in place and restore, as `Plaintext.consume_string` does |
| Resolver `:204` | Tail `byteslice` of a secret value (PEMs) | Copy straight into the `SecretBuffer` through Fiddle, as `json_scanner.rb:191` does |
| `vault_tls_options.rb:201` | `pem.b` on a private-key PEM | `[pem].pack("a*")` |
| `tokens.rb:46` and `VaultHttp.valid_token?` | `bytes.dup`, `token.b`: only tokens over 615 bytes | Check the bytes in place; `SecretBuffer.from(bytes, keep_source: true)` |

As built for the sweep:
- `ArrayUtility.zero_memory(string, shared: true)` first zeroes the buffer string points at, shared or
  not, then wipes string as before. It is opt-in and used once, in `VaultJson.parse`, on the transport's
  own buffer. On a caller's String it could zero a frozen literal that shares the buffer.
- `SecretBuffer#write(string, offset, from:, length:)` copies a range straight from the String's memory.
  The resolver's `copy` uses it instead of a `byteslice`.
- `Text.utf8_of` copies with `[text].pack("a*")`, or relabels its own `encode` result in place.
- `write_from_io` reads with `io.read(nil, buffer)`, so `io` must take a buffer argument, as `IO` and
  `StringIO` do. `perform` relabels `JSON.generate`'s result in place. The transport appends a chunk
  that fits as it is. `read_pem` copies with `pack`. `valid_token?` checks the bytes in place;
  `StaticVaultToken.protect` encrypts from a `SecretBuffer`. The `TOKEN` regexp is gone.
- Tests: `test/buffer_sharing_test.rb` in the Vault gem has one heap-scan test per Vault site, and the
  resolver and `zero_memory` have their own. Each fails on the old code; each resolver fix is needed on
  its own.

Left, outside `zero_memory`: `=~` and `scan` share too, so `loader.rb:183` (`pem.scan` on a private key)
and Azure `credentials.rb:192` (`JSON.parse` of a token response) leave unwiped copies. Neither site
wipes today. The first is rewritten by group 11's PEM-marker fix; the second is the Azure-tokens-as-
Strings observation.

---

## Group 8 — Names and secrets in messages

**Findings:** L12 reopened (secret names still reach logs and spans with sensitive logging off: Vault
transport errors, `ProtectedCache`'s duplicate-name message, `FilePerSecretCache` paths in span status).
Nits: a `PKCS11:` URI in another case or with a leading space is quoted whole, `pin-value` included
(`validator.rb`); `HttpsReader` quotes a rejected base address with its userinfo; `strict_utf8`
re-raises without `cause: nil`, so the cause quotes a name's bytes; `"expires_on": 1e400` from the Azure
CLI raises a raw `FloatDomainError`.

**Approach:**
- Vault transport: in `HashiCorpVaultSecretCache#read`/`fetch`, rescue the status-less
  `HttpRequestError` and `VaultTimeoutError` and re-raise through `LoggedNames.withhold(message, path)`,
  with `cause: nil`. The transport itself keeps the path, since a direct Vault client user wants it.
- `ProtectedCache` duplicate add, and `TrustedFile` refusals under `FilePerSecretCache`: route the
  messages through `LoggedNames`. For the span, `in_span` records the withheld message, not the raw one.
- PKCS11 nit: treat this as a fix, not a nit, since it quotes a PIN. Match the `pkcs11:` scheme
  case-insensitively after stripping, and never quote the URI in the generic message.
- `HttpsReader` base address: redact userinfo as `VaultHttp.api_base` does.
- `strict_utf8`: raise with `cause: nil`, as L3's conversion error does.
- Azure `expires_on`: refuse a non-finite value with the library's error. It already fails closed.

**Done when:** with sensitive logging off, a fetch from an unreachable Vault, a duplicate `add` and an
untrusted secret file each produce a log line and span status without the secret's name; a mixed-case
`PKCS11:` URI with a `pin-value` produces a message without it.

**Status (2026-12-22): done, committed in `8dad04a`.** As built:
- **`LoggedNames.raise_withheld(error, name)`.** It raises `error` unchanged when its message doesn't name
  the secret or sensitive logging is on. Otherwise it raises a fresh copy of the same class: the message
  withheld, the instance variables copied (String ones withheld too, such as a `FileNotFoundError`'s
  path), the backtrace kept, and no cause.
  - Why a fresh copy rather than `error.exception(text)`: that clones the cause, and
    `raise …, cause: nil` doesn't clear a cause already set.
  - Why no cause: OpenTelemetry's `record_exception` records `full_message`, which includes the whole
    cause chain, and a `TrustedFile` refusal's cause can be an `Errno` quoting the path.
- **Vault transport failures.** `HashiCorpVaultSecretCache#send_request` passes status-less
  `HttpRequestError` and `VaultTimeoutError` through `raise_withheld`. The class is kept, so a transient
  failure is still retried. The message reads `…GET /v1/secret/data/[name withheld] failed: …`. The
  transport itself still quotes the path, for direct Vault client users.
- **`ProtectedCache#add`.** A duplicate says "An item with that name has already been added." with
  sensitive logging off. The .NET message, with the name, is kept for sensitive logging on.
- **`FilePerSecretCache#read`.** Any refusal other than "not found" goes through `raise_withheld`, so the
  populate and decrypt spans record it without the name. A folder path that happens to contain the name
  is withheld there too.
- **Nits.**
  - A `PKCS11:`-style URI in any case or with leading space is checked for a PIN. Without one, it gets
    a message that doesn't quote it.
  - `HttpsReader` quotes a rejected address without user info, query or fragment, and doesn't quote
    one it can't parse.
  - `Text.strict_utf8` raises with `cause: nil`.
  - The Azure CLI's `expires_on: 1e400` is an `AzureCredentialError`.
- **Tests.** `test/support/telemetry.rb` gains `NameWithheld#assert_name_withheld`. It checks every log
  line, the logged exception's `full_message`, and each span's status and recorded exceptions, cause
  chains included. It is used for an unreachable Vault, a duplicate `add` and an untrusted secret file.
  `logged_names_test.rb` covers `raise_withheld` directly.
- Checks: each new test fails on the old code. Every gem is at 100% line and branch coverage, the full
  `rake test` passes, and RuboCop is clean.

---

## Group 9 — HTTP limits

**Findings:** L29 (`HttpsReader` has no overall deadline or size limit before the body), L30 (Vault
chunk-size line read without a cap), L31 (Vault proxy CONNECT reply has neither the deadline nor the head
cap). Also the comment at `http_transport.rb:231-232`, which says `https_proxy` is honoured; net-http
0.6.0 reads only `http_proxy` and `no_proxy`.

**Approach:**
- Move `Watchdog` and `HeadLimit` from `http_transport.rb` into `hkdfguard-cache`.
  `hkdfguard-integration-hashicorpvault` already depends on it, so both readers share one
  implementation.
- L29: `HttpsReader` starts the watchdog before the request is sent and applies the head cap from the
  first read, so one deadline covers the whole exchange.
- L30: keep a per-line cap in `HeadLimit#rbuf_fill` for the life of the connection, not only the head,
  so a chunk-size line is bounded. With `request_timeout = 0` the cap is then the only bound, so the
  test uses that setting.
- L31: start the deadline before `http.start`, so CONNECT is inside it, and attach `HeadLimit` before
  CONNECT. Test with the reviewer's slow proxy: one header every 0.3 s against `request_timeout: 1`.
- Correct the `https_proxy` comment, and say in the Vault how-to which variables are read.

**Done when:** a stalled head, an unterminated chunk-size line and a slow CONNECT reply each end within
the deadline with bounded memory, in both readers.

**Status (2026-12-23): done, committed in `4bee668`.** As built:
- **`HkdfGuard::Cache::LimitedHttp`** (new, `hkdfguard-cache/lib/hkdfguard/cache/limited_http.rb`): the
  Vault transport's `LimitedHttp`, `HeadLimit` and `Watchdog`, moved down. Both clients use it; the
  Vault transport refers to it.
- **L30.** `HeadLimit` became `LineLimit`. While the head is read, it keeps its budget. After the head,
  any line read through `readuntil` (a chunk-size line, a trailer) is capped at `MAX_LINE_BYTES`
  (64 KiB) for the life of the connection. The cap applies only while a line is read, since a body read
  consumes the buffer as it goes.
- **L31.** Net::HTTP reads the reply to CONNECT through a `BufferedIO` local to `connect`, before the
  connection's `@socket` exists, so there is nothing to shut down.
  - `LimitedHttp#connect` records the connecting thread, and `cut!` raises `DeadlinePassed` (a
    `Timeout::Error`) into it.
  - `Thread.handle_interrupt` lets the exception in only while Net::HTTP connects. One raised as
    connecting ends is delivered before `connect` returns, where the new socket is closed, so it never
    lands in the exchange.
  - Both clients now start the watchdog before `http.start`.
  - The CONNECT reply gets the deadline but not the head cap: that would mean patching
    `Net::HTTP#connect`. With Vault's `request_timeout` 0 it is unbounded, as the Vault how-to now says.
    The how-to also says `https_proxy` isn't read, and the transport's comment is corrected.
- **L29.** `HttpsReader` uses `LimitedHttp`. Its `timeout` now bounds the whole attempt: connecting
  (through a proxy too), TLS, the head and the body, with the head capped at 64 KiB. Before, it bounded
  each step and then the body. An answer finished after the watchdog fired is wiped and failed, as in
  the Vault transport. The failure message is now "the exchange took more than N seconds".
  `HttpsReader.new` takes `clock:`, for tests.
- **Tests.**
  - `test/support/slow_peers.rb`: a proxy that trickles its CONNECT reply forever, and a server that
    sends an endless line.
  - `limited_http_test.rb`: the CONNECT deadline, the line and head caps, a deadline landing as
    connecting ends, and `cut!` with no socket.
  - `HttpsReader`: a trickled head, a trickling proxy, and a late answer.
  - Vault transport: a trickling proxy, and an endless chunk-size line with no timeout.
  - On the old code: the trickled head took past the timeout; both proxy tests hung until killed (past
    30 and 40 s, against a 1 s timeout); the chunk-size line was buffered until EOF.
- Checks: every gem is at 100% line and branch coverage, the full `rake test` passes (the timing tests
  five runs in a row), and RuboCop is clean.

---

## Group 10 — Vault client input handling

All in `gems/hkdfguard-integration-hashicorpvault/lib/hkdfguard/integration/hashicorp_vault/`.

**Findings:** L32 (opaque redirect `Location` raises `NoMethodError`), L33 (empty inner path segments
accepted), L34 (per-request `response_wrapping_ttl` not validated). Nit: `vault_tls_options.rb:183`
passes no passphrase to `OpenSSL::PKey.read`, so an encrypted client key may prompt on a terminal.

**Approach:**
- L32: `redirect_target` fails with "could not read the redirect location" when
  `location.host.to_s.empty?`.
- L33: `escape_path_segment` raises when `value.split("/", -1).any?(&:empty?)`. Check the generated
  methods' tests for a segment that legitimately contains `/`.
- L34: `VaultRequestOptions#merge` applies the client setter's check (`Numeric`, `>= 0`).
- Nit: first confirm the prompt happens. If it does, pass an explicit passphrase (the configured one, or
  an empty one so OpenSSL fails rather than prompts).

**Done when:** `Location: https:evil.example` raises `HttpRequestError`; `kv_v2_read("/")` and `"a//b"`
raise before sending; a negative per-request TTL raises.

**Status (2026-12-23): done, committed in `10ed1a5`.** As built:
- **L32.** `VaultHttp.redirect_location` returns nil for a location with no host, after resolving a
  relative one. So `https:evil.example`, `http:evil.example` and `https:/v1/to` all fail as "could not
  read the redirect location", where the old code raised `NoMethodError`. The check sits in
  `redirect_location` rather than `redirect_target` to keep that method within RuboCop's complexity
  limit.
- **L33.** `escape_path_segment` refuses an empty segment ("/", "a//b", "/a", "a/") with "A path
  parameter can't have an empty segment (…)". A multi-segment mount path such as `team/kv` is still sent
  escaped. Vault's own handling of an escaped empty segment wasn't tested; the client no longer sends
  one.
- **L34.** The check now lives in `RequestModifiers.check_wrapping_ttl`. `merge` uses it, so a
  per-request TTL that is negative or not a number raises `ArgumentError`, as the client's setter does.
- **The nit, confirmed first.** Under a pseudo-terminal, `OpenSSL::PKey.read(pem)` on an encrypted key
  printed "Enter PEM pass phrase:" and loaded the key with whatever was typed. With no terminal, it
  printed the prompt to stderr and failed. `VaultTlsOptions#private_key` now reads with an empty
  passphrase, which never prompts, and refuses an encrypted PEM key with a message pointing to the
  PKCS#12 client key store. There is no option for a PEM key password; the Vault how-to says so.
- Checks: each new test fails on the old code. Every gem is at 100% line and branch coverage, the full
  `rake test` passes, and RuboCop is clean.

---

## Group 11 — Certificates and options

**Findings:** the PEM-marker observation reopened (the encrypted-PEM check is still bypassable), L35
(public-key PEM in the key file escapes as `ArgumentError`), L36 (`LoadedCertificate` marshals its
private key in the clear), L37 (strict `from_h` accepts one option under two spellings). Also the failing
`test_a_pfx_without_a_mac_is_refused_whatever_password_is_named` (`loader_test.rb:214`) on OpenSSL 3.0.13.

**Approach:**
- PEM marker: don't give OpenSSL the whole file. Require exactly one `ENCRYPTED PRIVATE KEY` block,
  base64-decode it, and call `OpenSSL::PKey.read(der, password)` on that alone. Test the three files
  from the finding: trailing space on the label, a UTF-8 BOM, and raw DER before a decoy.
- L35: raise `CryptographicError` in `with_key` unless `key.private?`.
- L36: `LoadedCertificate#marshal_dump` raises `TypeError`. Per decision 9, `SecretBuffer`, `Plaintext`
  and the providers refuse `Marshal` too.
- L37: `each_known` tracks the attributes already seen. A second spelling raises in strict mode and
  warns otherwise, as decision 3 does for unknown keys.
- Failing test: run `Loader#check_protected` on the bytes before `OpenSSL::PKCS12.new`. The message is
  then "has no MAC" on every OpenSSL, and the check no longer depends on OpenSSL's behaviour, which on
  some versions opens a MAC-less file with any password. Today it runs only when the store has a key
  (`loader.rb:120`), which isn't known before parsing. So either `Pkcs12Protection` learns to tell a
  key-bearing file from the ASN.1, or a certificate-only file without a MAC is refused too. Decide which
  when the test is written.

**Done when:** each crafted PEM raises `CryptographicError` with a password configured; a public-key
PEM raises `CryptographicError`; `Marshal.dump` of a `LoadedCertificate` raises; two spellings of one
option raise under strict; `loader_test.rb` passes on OpenSSL 3.0.13.

**Status (2026-12-23): done, committed in `b8d36b4`.** As built:
- **PEM marker.** With a password configured, `pem_key` gives OpenSSL only the decoded body of the
  `ENCRYPTED PRIVATE KEY` block, never the file. `encrypted_der` requires "PRIVATE KEY" to appear in the
  file exactly twice, in that block's BEGIN and END lines. Any other key label is refused, however
  OpenSSL would read it, and so is a second encrypted block. The search uses `byteindex`, not a Regexp:
  `scan` left a frozen copy sharing the key file's buffer, which outlived the wipe. The block itself is
  ciphertext. Text outside the block, such as `openssl pkcs12`'s "Bag Attributes" preamble, is still
  accepted. The three crafted files from the finding (a trailing space on the label, a UTF-8 BOM, raw
  DER before a decoy) now raise `CryptographicError`. The first two fail as "holds no ENCRYPTED PRIVATE
  KEY", and the third as a wrong password, since only the decoy reaches OpenSSL. Without a password the
  file is read whole, as before, with an empty passphrase.
- **L35.** `with_key` checks through `matches?`, which turns OpenSSL's `ArgumentError` ("private key is
  needed") into `CryptographicError` "The key … is a public key: the certificate's private key is
  needed." It rescues rather than calling `private?`, because a generic `OpenSSL::PKey::PKey` (Ed25519,
  or a provider's key) has no `private?`.
- **L36 and decision 9.** The new `HkdfGuard::Unmarshallable` (in abstractions) defines `marshal_dump`
  to raise `TypeError` "… holds secret material and can't be marshalled." It is included by
  `SecretBuffer`, by the `Abstractions::CryptoProvider` interface (so by `InMemoryCryptoProvider`,
  `NativeCryptoProvider` and any other provider), and by `LoadedCertificate`. `Plaintext` is a module
  with no instances, so there is nothing of it to marshal. Before this, the buffer and the providers
  already failed `Marshal`, but only because they hold a `Mutex`. `LoadedCertificate` dumped its key. A
  crafted `Marshal.load` payload is out of scope: Ruby sets the instance variables of a plain object
  without calling `marshal_load`, and loading untrusted Marshal data is unsafe anyway.
- **L37.** `each_known` records the attributes each Hash has set. It puts a second spelling in
  `ignored.repeated` as "ephemeral_key_storage (after EphemeralKeyStorage)" and
  "KeyFiles:0:path (after KeyFiles:0:Path)", and doesn't apply it. With `strict`, `report_repeated`
  raises `ArgumentError` "HkdfGuard option(s) given twice, under two spellings: …. Give each option
  once." Without it, the first spelling counts, after a warning: through the logger as the new
  `Diagnostics::Log` event 101 (`repeated_options_ignored`), else `Kernel#warn`. The old behaviour was
  that the last spelling won. One existing test passed `service_name:` and `SERVICENAME:` together and
  expected the second; it now passes one spelling.
- **The failing test.** `from_pkcs12` runs `Pkcs12Protection.problem` on the bytes before
  `OpenSSL::PKCS12.new`, so a file without a MAC is refused with "has no MAC" on any OpenSSL. For a test
  that doesn't depend on the version, a new test stubs `PKCS12.new` to raise "mac verify failure", as
  3.0 does. It is the second option from the plan, refined: `Pkcs12Protection` now tells, from the
  ASN.1, whether a file without a MAC can hold a key. It can't hold one when every ContentInfo is in
  the clear and every bag, nested ones included, is a certBag or crlBag. Such a file, certificates
  alone, is accepted. Encrypted contents, a shrouded key bag, or a bag of a type it doesn't know all
  count as a possible key. A structure the check can't read gets `UNCHECKABLE`, and is refused only if
  OpenSSL then finds a key in it, as before.
- Tests: the PKCS#12 and PEM protection tests moved from `loader_test.rb` (over RuboCop's 400 lines) to
  the new `key_protection_test.rb`. The shared helpers moved to `test/loader_files.rb`
  (`CertificateTest::LoaderFiles`). Marshal tests are in `secret_bytes_test.rb`, `interfaces_test.rb`,
  `providers_test.rb` and `key_protection_test.rb`; the two-spellings tests are in
  `hkdfguard_options_test.rb` and `log_test.rb`.
- Docs: the README's differences from .NET, the certificate how-to and the Rails how-to.
- Checks: each new test fails on the old code. Every gem is at 100% line and branch coverage, the full
  `rake test` passes, and RuboCop is clean. Not yet run on OpenSSL 3.0.13 itself; the stub stands in
  for its refusal.

---

## Group 12 — macOS loader

**Findings:** L38 (`DYLD_LIBRARY_PATH` checked by existence, at one instant, in the current `ENV`).

**Approach:** add `DYLD_LIBRARY_PATH` to `REFUSED_DYLD_VARIABLES` and refuse any non-empty value (see
decision 6). That removes the window between the check and `dlopen`, and makes owner and mode checks
unnecessary. Read the value dyld started with, not only `ENV`, as L7 does on Linux, or say in the
message and the docs that only the current `ENV` is checked.

**Done when:** the loader refuses to load with `DYLD_LIBRARY_PATH` set, on a real macOS run of the
native tests.

**Status (2026-12-23): done, committed in `5fb5ccf`.** As built:
- **Refused outright.** `DYLD_LIBRARY_PATH` is in `REFUSED_DYLD_VARIABLES`, so any non-empty value
  refuses before anything else is checked (decision 6). This removes the window between the check and
  `dlopen`, and with it the need to check each entry's owner and mode. The leaf-name check went with
  it: `refuse_on_library_path`, `refuse_shadowed_dependencies`, `SHADOWABLE_LEAF_NAMES` and
  `System#exist?`. `read_library` still parses the dependency load commands, which keeps its structural
  checks, but the loader no longer uses the names. `DYLD_FALLBACK_LIBRARY_PATH` is still allowed: dyld
  searches it only for an install name it can't find, and the library's dependencies are system
  libraries named by absolute path.
- **The environment dyld read.** `MacOs::System.read_initial_environment` reads the process's start-up
  block with `sysctl(CTL_KERN, KERN_PROCARGS2, pid)`: argc, the executable path, padding, the
  arguments, then the environment up to an empty entry. That is what exec left in memory, which `ENV`
  changes don't touch. It is read when the gem is required (`STARTUP_ENVIRONMENT`), as on Linux, and
  again at load if that failed. The loader's new `startup_environment` parses it the way the Linux
  loader parses `/proc/self/environ`: nil refuses as unreadable, and a block that isn't NAME=value
  entries refuses as overwritten. `refuse_shadowing(env, initial)` refuses a variable set in either.
  The message for a start-up value says to start the process without it.
- **Title changes, measured.** Ruby's `$0 =` zeroes the whole argument and environment area, even for
  a 5-character title, leaving the first argument and nothing else. `environment_of` reports that as an
  overwrite (`"\0"`, which the loader refuses) in two cases: when an argument after the first reads as
  empty, or when there is a single argument and no environment, since that case can't be told from a
  real empty environment. A process started with `env -i` and a script still loads. Checking for an
  empty environment while `ENV` has entries was tried and dropped: macOS's frameworks set
  `__CF_USER_TEXT_ENCODING` in-process, so it refused `env -i`. A real empty argument after the first
  (`ruby x.rb ""`) is refused too, which fails closed.
- **verify_loaded_image.** The message no longer blames `DYLD_LIBRARY_PATH`, which can't be set by
  then; it says the image was substituted after it was verified.
- **On real macOS** (this Mac, with the system install): with `DYLD_LIBRARY_PATH=/nonexistent`, the new
  code refuses ("DYLD_LIBRARY_PATH was set when this process started …"), including after
  `ENV.delete`. The old code loaded the library. Without it, the native integration tests load and pass.
- Tests (`mac_os_loader_test.rb`): any `DYLD_LIBRARY_PATH` refused before loading; a variable set at
  start but unset now refused; every refused variable, in either environment; the start-up block's
  parsing; and, on macOS only, a child process that sees its start-up variable after `ENV.delete`. The
  four leaf-name tests were removed with the code they tested.
- Docs: the README's macOS loader line.
- Checks: each new test fails on the old code. Every gem is at 100% line and branch coverage, the full
  `rake test` passes, and RuboCop is clean.

---

## Group 13 — Release scripts

**Findings:** L39 (`check_gems.rb` compares raw paths; name and platform unchecked), L40
(`--check-published` passes when no digest is listed). L23 (release workflow runs from the tagged
commit's own copy) is still open and depends on GitHub settings.

**Approach:**
- L39: `check_files` refuses any path that isn't already clean (`path == Pathname(path).cleanpath.to_s`,
  no `..`, not absolute). `shared_files` keys on the cleaned path. `check_gem` asserts `spec.name`
  equals the name the file stands for and `spec.platform == Gem::Platform::RUBY`. Test with three gems
  built by `Gem::Package.build`, one per defect.
- L40: `published_mismatch` treats a listed version with no ruby-platform digest as a problem, as the
  push path does (see decision 7). Confirm first whether the versions API omits yanked versions.

**Done when:** each malformed gem is reported, and `--check-published` fails for a version that is
listed without a ruby-platform digest.

**Status (2026-12-23): done, committed in `96bf86a`.** As built:
- **L39, paths.** `check_files` refuses any path for which `clean_path?` is false: absolute, a `..`
  part, or different from its `Pathname#cleanpath` (a `.` part or an empty one). The message is
  "hkdfguard-x ships lib/hkdfguard/../rubygems_plugin.rb, which isn't a clean relative path." The
  `lib/hkdfguard/` test runs only on clean paths. `shared_files` keys on the cleaned path, so
  `lib/hkdfguard/./y.rb` in one gem and `lib/hkdfguard/y.rb` in another are reported as one file.
- **L39, identity.** A new `check_identity(spec, name)`, run by `check` on each package with the name its
  file stands for, reports a spec whose name differs ("hkdfguard-x-1.0.0.gem holds hkdfguard-other, not
  hkdfguard-x.") and a platform other than ruby. It is separate from `check_gem`, whose messages name
  `spec.name`.
- **L40, yanked versions confirmed.** RubyGems.org's source settles it: the v1 versions API
  (`Api::V1::VersionsController#show`) and the v2 one both read `Rubygem#public_versions`, which is
  `versions.by_position.published`, and `published` is `indexed`. A yanked version is listed by neither,
  and nothing public serves its digest. So that case is documented, not checked: the header of
  `push_gems.rb` and the workflow's comment say a pushed-then-yanked version passes the pre-check and
  fails at the push, after the GitHub Release.
- **L40, the fix (decision 7).** `published_mismatch` now looks at every entry for the version
  (`listed`). No entry still passes, since nothing is known to be there. An entry with no ruby-platform
  SHA-256 (another platform only, or a ruby entry without `sha`) fails: "…'s version is listed on
  RubyGems.org with no SHA-256 for the ruby platform (listed: java), so its bytes can't be compared."
  `published_sha`, which the push path uses, is now `ruby_sha(listed(...))`, so it behaves as before.
- Tests: an unclean path of each kind (`..`, `.`, absolute, leading `..`, empty part); two spellings of
  one path in two gems; a gem of another name, and one for another platform; through `check`, a file
  named for one gem holding another, for x86_64-linux; and `--check-published` with a java-only entry,
  a ruby entry without `sha`, and another version only.
- Checks: each new test fails on the old code (4 in `check_gems_test.rb`, 1 in `push_gems_test.rb`).
  `rake build:check` passes on the repository's 19 gems, the full `rake test` passes, and RuboCop is
  clean. The scripts aren't in the per-gem coverage run.

---

## Second-review nits

**Status (2026-12-23): done, not yet committed.** Six of the seven were already fixed by the groups:
`AeadSession.create` (`881ffc7`); the `PKCS11:` spelling, the base address's user info, `strict_utf8`'s
cause and the CLI's `1e400` (`8dad04a`); and the encrypted Vault client key (`10ed1a5`). Each has a
test, and the findings doc now marks each with its commit. The seventh, `flock`, was fixed in
`881ffc7`, but `UnixSystem#open` still let any other `Errno` out raw. A link swapped in after the
checks gives `ELOOP`, whose message names the resolved path. `open` now raises `IOError` ("Could not
open 'link.txt' (errno 62).", on macOS) for any other `SystemCallError`, and drops the cause from every error it
raises, the `flock` one included, since the system's error names the resolved path rather than the
one given.
- Tests (`trusted_file_test.rb`): a real symlink opened through `open` is an `IOError` with no cause;
  the not-found, access-denied and lock errors have no cause. They fail on the old code (3 failures).
- Checks: `hkdfguard-securefile` is at 100% line and branch coverage, and RuboCop is clean. In the full
  `rake test`, every suite passes except `hkdfguard-native` and `hkdfguard-native-interop`. Their
  integration tests fail with `CryptoError` (-5) from the installed native library, on clean HEAD as
  well, and the library's own `hkdfguard wrap` command fails the same way. That is the host, not this
  change: they passed in group 12's run. Both gems are still at 100% coverage.

## Decisions

All five recommendations were adopted on 2026-12-22.

| # | Decision | Adopted |
|---|---|---|
| 1 | L19: fold ASCII only in DN matching, stricter than .NET | Yes, and file upstream |
| 2 | M4: redirect allow-list (default: configured host) or strip credentials on cross-host redirects | Allow-list, and file upstream |
| 3 | L5: strict `from_h` by default or opt-in | Opt-in, with a warning for unknown keys |
| 4 | L6: refuse in a forked child, or restart rotation | Refuse |
| 5 | L12: may Ruby's error messages drop names that .NET's keep? | Yes, if .NET keeps them, and file upstream |

Second review: all four recommendations were adopted on 2026-12-22.

| # | Decision | Adopted |
|---|---|---|
| 6 | L38: refuse any non-empty `DYLD_LIBRARY_PATH`, or check each entry's owner and mode | Refuse: simpler, and closes the window between check and `dlopen` |
| 7 | L40: treat a listed version with no ruby-platform digest as a failure, or document the limit | Failure |
| 8 | L37: a second spelling raises in strict mode and warns otherwise | Yes, as decision 3 |
| 9 | L36: refuse `Marshal` for `LoadedCertificate` only, or also `SecretBuffer`, `Plaintext` and the providers | All of them, in group 11 |

## Upstream follow-ups

File these against hkdfguard-dotnet and hkdfguard-python once each Ruby fix lands, since the behaviour is
shared: M4 (redirect host check), L19 (DN folding), L5 (unknown configuration keys), and L12 (names in
messages): .NET does log them, since `OperationFailed` takes the exception and its caches put the name
in the message (for example `AzureKeyVaultSecretCache.cs:132`). Also check whether M1's protection check applies to .NET's
`X509CertificateLoader.LoadPkcs12`, which pairs the key with its certificate but may still accept an
unprotected file.

From the second review, check whether these apply to the other ports before filing: L28 (a closed
provider admitting calls while one is in flight), L37 (one option under two spellings, which .NET's
case-insensitive binder may resolve differently), and the PEM-marker bypass if .NET reads the whole file.

## Outside this plan

- The observations that need no change: Vault `unwrap`'s `creation_path` (document it in the Vault
  how-to), cached values never refreshed, Azure tokens as Strings (partly covered by M2),
  `GoogleSecretManagerSecretCache::PROJECT` accepting `..`, `FlatConfiguration#fold`, and soft-fail
  revocation.
- The review's "Not covered" list: Windows and macOS were reviewed by reading only, so the first Windows
  CI run and a macOS run of the native tests are reviews in themselves. The pinned root hash and SID
  constants, dependency vulnerability scanning (add `bundle audit` to CI in group 3), and threaded stress
  tests are separate work.
- The second review's failures in `hkdfguard-native` and `hkdfguard-native-interop` (status -4): the
  host's `/etc/hkdfguard/policy.toml` names no `tpm.auth_groups` entry for the test service. Host
  configuration, not code.
- The second review's "Not covered" list adds: the native library itself, whether action SHAs match
  their tags, OpenSSL versions other than 3.0.13, and real cloud stores, Vault and PKCS#11 providers.
