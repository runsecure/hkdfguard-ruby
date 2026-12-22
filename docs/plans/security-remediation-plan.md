# Security findings: remediation plan

This plan groups the 30 findings in [security-findings.md](../security-findings.md) (5 medium, 25 low)
into six pieces of work. Each group touches one area of the code, so it can be one pull request with one
reviewer who knows that area. Groups are ordered by their most severe finding and by whether it applies
in a default configuration.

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

## The groups

| # | Group | Findings | Gems or files | Size | Blocks |
|---|---|---|---|---|---|
| 1 | Certificate loading | M1, L18, L19, PEM-marker observation | `hkdfguard-options-certificate` | S | — |
| 2 | Secrets leaking from caches and credentials | M2, L11, L12, L13 | `hkdfguard-cache`, `-cache-azurekeyvault`, `-cache-hashicorpvault`, `-diagnostics` | M | — |
| 3 | Release and supply chain | M3, L20, L21, L22, L23, L25 | `scripts/`, `Rakefile`, `gemspec_helper.rb`, `.github/`, `Gemfile.lock` | M | the first release |
| 4 | Vault client | M4, L14, L15, L16, L17, L24, error-message observation | `hkdfguard-integration-hashicorpvault` (and its generator) | M–L | — |
| 5 | Native loader and trusted files | M5, L7, L8, L9, L10 | `hkdfguard-native-interop`, `hkdfguard-securefile` | L | — |
| 6 | Crypto core and options | L1, L2, L3, L4, L5, L6 | `hkdfguard-abstractions`, `-cryptoprovider-managed`, `-dataencryptionkey`, `-native`, `-options` | M | — |

S: about a day. M: two to three days. L: most of a week, with Linux and Windows testing.

Suggested order: 1 and 2 first (M1 and M2 apply by default), with 3 alongside them, since it touches no
library code and must be done before the first tag is pushed. Then 4, 5 and 6. Group 5's Windows item
(L10) waits for the CI Windows runner, which is also the first run of that code at all.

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

## Decisions

All five recommendations were adopted on 2026-12-22.

| # | Decision | Adopted |
|---|---|---|
| 1 | L19: fold ASCII only in DN matching, stricter than .NET | Yes, and file upstream |
| 2 | M4: redirect allow-list (default: configured host) or strip credentials on cross-host redirects | Allow-list, and file upstream |
| 3 | L5: strict `from_h` by default or opt-in | Opt-in, with a warning for unknown keys |
| 4 | L6: refuse in a forked child, or restart rotation | Refuse |
| 5 | L12: may Ruby's error messages drop names that .NET's keep? | Yes, if .NET keeps them, and file upstream |

## Upstream follow-ups

File these against hkdfguard-dotnet and hkdfguard-python once each Ruby fix lands, since the behaviour is
shared: M4 (redirect host check), L19 (DN folding), L5 (unknown configuration keys), and L12 (names in
messages): .NET does log them, since `OperationFailed` takes the exception and its caches put the name
in the message (for example `AzureKeyVaultSecretCache.cs:132`). Also check whether M1's protection check applies to .NET's
`X509CertificateLoader.LoadPkcs12`, which pairs the key with its certificate but may still accept an
unprotected file.

## Outside this plan

- The observations that need no change: Vault `unwrap`'s `creation_path` (document it in the Vault
  how-to), cached values never refreshed, Azure tokens as Strings (partly covered by M2),
  `GoogleSecretManagerSecretCache::PROJECT` accepting `..`, `FlatConfiguration#fold`, and soft-fail
  revocation.
- The review's "Not covered" list: Windows and macOS were reviewed by reading only, so the first Windows
  CI run and a macOS run of the native tests are reviews in themselves. The pinned root hash and SID
  constants, dependency vulnerability scanning (add `bundle audit` to CI in group 3), and threaded stress
  tests are separate work.
