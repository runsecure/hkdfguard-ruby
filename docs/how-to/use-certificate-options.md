# Open a certificate from a file or a Linux OpenSSL provider

`hkdfguard-options-certificate` opens one certificate - and its private key - from where
configuration says it is, and hands it over ready for an `OpenSSL::SSL::SSLContext`. This guide sets
up each source and runs the opt-in provider tests.

The Ruby port opens two sources itself:

- **File**: a PKCS#12 file, or a PEM certificate with an encrypted PEM key, whose password is a
  protected secret.
- **Linux**: a certificate file whose key an OpenSSL 3 provider holds - a TPM's through
  `tpm2-openssl`, a token's through `pkcs11-provider`. The key never enters the process.

The Windows certificate store and the macOS keychain are configured as in .NET, but the Ruby port
can't read either: OpenSSL can't use the key a store holds. The loader reads them only through a
`store_reader:` you supply, and otherwise raises `HkdfGuard::PlatformNotSupportedError`. See
[The Windows store and the macOS keychain](#the-windows-store-and-the-macos-keychain).

## 1. Install

```ruby
gem "hkdfguard"
gem "hkdfguard-options-certificate"
gem "hkdfguard-encryptedconfiguration" # or another protected cache for the key's password
```

```ruby
require "hkdfguard/options/certificate"

Cert = HkdfGuard::Options::Certificate
```

The examples call `HkdfGuard::Options::Certificate` `Cert`. You need Ruby's openssl gem 3.2 or later
over OpenSSL 3 for the Linux provider source; the file source works with any OpenSSL Ruby supports.

## 2. Configure

`CertificateOptions` holds exactly one source - `windows`, `macos`, `linux` or `file` - plus
`require_private_key` (true unless set) and an optional `thumbprint`. Build it from keywords, or
read it from a configuration Hash with `from_h`, which takes .NET's PascalCase keys (as in an
`appsettings.json`) or snake_case, as Strings or Symbols, ignoring case:

```ruby
options = Cert::CertificateOptions.from_h(
  "File" => { "Path" => "/etc/myapp/tls.pfx", "PasswordSecretName" => "tls-pfx-password" }
)

# The same, from keywords:
options = Cert::CertificateOptions.new(
  file: Cert::CertificateFileOptions.new(path: "/etc/myapp/tls.pfx", password_secret_name: "tls-pfx-password")
)
```

The other shapes, as configuration:

```json
"Certificate": { "File": { "Path": "/etc/myapp/tls.crt", "Format": "Pem", "KeyPath": "/etc/myapp/tls.key", "PasswordSecretName": "tls-key-password" } }
"Certificate": { "Linux": { "Provider": "tpm2", "KeyUri": "/etc/myapp/tls-key.pem", "CertificateFile": "/etc/myapp/tls.crt" } }
"Certificate": { "Linux": { "Provider": "pkcs11", "KeyUri": "pkcs11:token=hkdfguard;object=tls;type=private?pin-source=file:/etc/myapp/token.pin", "CertificateFile": "/etc/myapp/tls.crt" } }
"Certificate": { "File": { "Path": "/etc/myapp/tls.pfx", "PasswordSecretName": "tls-pfx-password" }, "Thumbprint": "4053B90A3084855D629DA8FFB1840AA8FBAE1E32" }
```

Every path must be absolute. `from_h` raises `ArgumentError` for a value that can't be what its key
needs, and ignores keys it doesn't know.

## 3. Load it

```ruby
# passwords is a protected cache holding the key's password; see section 4.
loader = Cert::CertificateOptionsLoader.new(passwords: passwords)

certificate = loader.load(options) # a Cert::LoadedCertificate
context = certificate.configure(OpenSSL::SSL::SSLContext.new)
server = OpenSSL::SSL::SSLServer.new(TCPServer.new("0.0.0.0", 8443), context)
```

`load` checks the options first, then opens the source, and returns a `LoadedCertificate` with
`certificate` (an `OpenSSL::X509::Certificate`), `private_key` (an `OpenSSL::PKey`, or `nil` when
none was required), `chain` (the other certificates that came with it, issuer first), `subject`,
`thumbprint` (SHA-1, upper-case hex), `not_before` and `not_after`. `configure(context)` sets the
context's `cert`, `key` and `extra_chain_cert`, and returns the context; it raises
`HkdfGuard::InvalidOperationError` for a certificate without its key.

The certificate must be valid now, must have its private key when `require_private_key` is set, and
must have the pinned thumbprint, if any. What `load` raises:

| Error | When |
|---|---|
| `HkdfGuard::Options::ValidationError` (an `ArgumentError`; `failures` lists every rule broken) | The options break a rule: no source or more than one, a source for another operating system, a relative path, a missing `PasswordSecretName`, a malformed thumbprint, a Linux `KeyUri` that can't be opened |
| `HkdfGuard::KeyNotFoundError` | The password source holds no secret by the `PasswordSecretName` |
| `HkdfGuard::CryptographicError` | A file can't be read as its format, a wrong password, a key that isn't the certificate's, a thumbprint that doesn't match, a provider that can't be loaded or can't sign |
| `HkdfGuard::InvalidOperationError` | The certificate isn't valid now, or has no private key when one is required; or the key file has a password but the loader has no `passwords:` |
| `HkdfGuard::UnauthorizedAccessError`, `HkdfGuard::FileNotFoundError` | A file is refused by `TrustedFile`, or doesn't exist |
| `HkdfGuard::PlatformNotSupportedError` | A Windows or macOS store without a `store_reader:`, or a provider key on a Ruby whose OpenSSL has no providers |

To check options without loading anything, call
`Cert::CertificateOptionsValidator.new.validate(options)` (the failures, as messages) or
`validate!(options)` (raises `ValidationError`).

## 4. A file

A PKCS#12 file holds the certificate and its key, and needs its password even to read the
certificate alone:

```json
"Certificate": { "File": { "Path": "/etc/myapp/tls.pfx", "PasswordSecretName": "tls-pfx-password" } }
```

A PEM certificate needs a separate key file, which must be encrypted PKCS#8 (`-----BEGIN ENCRYPTED
PRIVATE KEY-----`). Convert a plain or traditional key with
`openssl pkcs8 -topk8 -v2 aes-256-cbc -in tls-plain.key -out tls.key`. A PEM certificate loaded with
`require_private_key: false` needs neither a key nor a password. The certificate file may hold the
chain after the certificate, and may be DER instead of PEM. It may not hold a private key, encrypted or
not: a combined certificate-and-key PEM is refused with `HkdfGuard::CryptographicError`, whether or not
the key is required. The same goes for `Linux.CertificateFile`.

The password is a secret in the protected cache given to the loader as `passwords:`, never a
configuration value in plain text. The loader decrypts it into a `SecretBuffer`, opens the key with
it, and closes the buffer. Any `ProtectedReadOnlyCache` works, for example a `ProtectedConfiguration`
over `ENV`:

```ruby
require "hkdfguard/encrypted_configuration"

# key_ring is your application's KeyRing. ENV["TLS_PFX_PASSWORD"] holds the password's protected
# value, "enc::v1::...", never the password itself.
passwords = HkdfGuard::EncryptedConfiguration::ProtectedConfiguration.new(ENV, key_ring)
loader = Cert::CertificateOptionsLoader.new(passwords: passwords)
options = Cert::CertificateOptions.from_h(
  "File" => { "Path" => "/etc/myapp/tls.pfx", "PasswordSecretName" => "TLS_PFX_PASSWORD" }
)
certificate = loader.load(options)
```

[Protect a certificate's password](protect-a-certificate-password.md) covers writing the protected
value, the other caches, and what can go wrong.

`File.AllowUnprotectedPrivateKey` (`allow_unprotected_private_key: true`) accepts a key file without
a password. It is for development only, and has no effect when `PasswordSecretName` names a password:
the file must then be protected by it. Without it, a PKCS#12 file is refused unless it has a MAC and
any key in it is encrypted - OpenSSL would otherwise open a file whose key sits in the clear with any
password. That check reads the file before OpenSSL does, so it gives the same answer on every OpenSSL
version. A PKCS#12 file of certificates alone needs a MAC too: without one, whoever can write the file
can swap the certificates. A PEM key file is
refused unless it holds exactly one `ENCRYPTED PRIVATE KEY` block and no other private key; only that
block is given to OpenSSL. Either way, the key must be the certificate's private key: a public key in
the key file is refused with `HkdfGuard::CryptographicError`.

The loader reads the certificate and key files through `HkdfGuard::SecureFile::TrustedFile`: each is
refused with `HkdfGuard::UnauthorizedAccessError` unless only the operating system's administrators
(root on Linux and macOS) could have written it and every folder above it. Keep that default in
production. When another account deploys the files - `/etc/myapp` owned by a `deploy` user, say -
name it:

```ruby
deploy = HkdfGuard::SecureFile::KeyFileTrust.new(unix_user_ids: [1001]) # or unix_group_ids:, windows_principals:
loader = Cert::CertificateOptionsLoader.new(passwords: passwords, file_trust: deploy)
```

Never name the account the application runs as, except on a developer machine. Each file may be at
most 1 MiB.

An access control list counts as well as the mode bits. On Linux, a file or folder that a trusted
group may write is refused if its POSIX ACL lets anyone outside the trust write it too (`getfacl`
shows it; remove the entry with `setfacl -x`). On macOS, so is a file or folder whose ACL lets anyone
outside the trust write it (`chmod -a`).

Keep the files on a local filesystem. On Linux and macOS a file on NFS, SMB, a virtual machine's shared
folder or a FUSE mount is refused, since the owner and mode shown there are its server's to choose.
FUSE is accepted when root or a trusted user mounted it. On macOS, so is a volume; one that ignores
ownership is refused. Docker Desktop's bind mounts, which show every file as root's, are accepted for
development. On Linux, a disk or disk image a desktop user has mounted (`/run/media/<user>`,
`/media/<user>`) can't be told from the system's own, and its files can show as root's: never configure a
path on one.

On Linux and macOS files are read without a lock, so another process holding one (`flock`) neither
blocks a read nor protects a file it is rewriting. Replace a certificate or key by writing the new
file beside it and renaming it into place, so it is never read half-written.

A PKCS#12 file encrypted with RC2, as older exports are, is refused with `CryptographicError`: OpenSSL
3 doesn't read it by default. Export it again with AES:
`openssl pkcs12 -export -keypbe AES-256-CBC -certpbe AES-256-CBC -in tls.crt -inkey tls.key -out tls.pfx`.

> The examples in this section and section 3 were checked on macOS with a managed ephemeral key ring,
> generated certificates in a folder only the checking account could write, and
> `file_trust: KeyFileTrust.new(unix_user_ids: [Process.euid])` so `TrustedFile` would accept that
> folder. In production keep the default trust, administrators only.

## 5. Linux: a key in the TPM (tpm2-openssl)

With swtpm standing in for the TPM:

```sh
sudo apt-get install tpm2-openssl swtpm
mkdir state && swtpm socket --tpm2 --tpmstate dir=state --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
  --flags not-need-init,startup-clear --daemon
export TPM2OPENSSL_TCTI=swtpm:host=127.0.0.1,port=2321      # unset on a host with a real TPM, which uses /dev/tpmrm0
openssl genpkey -provider tpm2 -provider base -algorithm EC -pkeyopt group:P-256 -out tls-key.pem   # a TSS2 PRIVATE KEY
openssl req -provider tpm2 -provider default -new -x509 -key tls-key.pem -subj /CN=api.example.com -days 30 -out tls.crt
```

```json
"Certificate": { "Linux": { "Provider": "tpm2", "KeyUri": "/etc/myapp/tls-key.pem", "CertificateFile": "/etc/myapp/tls.crt" } }
```

`KeyUri` is the absolute path of `tls-key.pem`, optionally written `file:/etc/myapp/tls-key.pem` - a
key blob only that TPM can load, not the key itself. The loader reads it through `TrustedFile`, like
the certificate, and refuses a file that isn't such a blob: a key in the clear belongs in `File`, with
a password. Only `tpm2` takes a file path, and OpenSSL's own providers (`default`, `base`, `legacy`,
`fips`, `null`), which hold no key, are refused. Ruby's OpenSSL reads a provider key only through the provider's decoder, from a
file, so a persistent handle (`handle:0x81000001`) is refused by the validator: give the TSS2 PRIVATE
KEY file instead. `Provider` is `tpm2` unless set.

## 6. Linux: a key in a PKCS#11 token (pkcs11-provider)

With SoftHSM standing in for the token (Ubuntu):

```sh
sudo apt-get install pkcs11-provider softhsm2 opensc
export SOFTHSM2_CONF=$PWD/softhsm2.conf PKCS11_PROVIDER_MODULE=/usr/lib/softhsm/libsofthsm2.so
mkdir tokens && printf 'directories.tokendir = %s/tokens\n' "$PWD" > softhsm2.conf
softhsm2-util --init-token --free --label hkdfguard --pin 1234 --so-pin 5678
(umask 077 && printf 1234 > token.pin)   # KeyUri may not hold the PIN itself: a pin-value is refused
pkcs11-tool --module $PKCS11_PROVIDER_MODULE --login --pin 1234 --keypairgen --key-type EC:prime256v1 --label tls --id 01
URI="pkcs11:token=hkdfguard;object=tls;type=private?pin-source=file:$PWD/token.pin"
openssl req -provider pkcs11 -provider default -new -x509 -key "$URI" -subj /CN=api.example.com -days 30 -out tls.crt
```

```json
"Certificate": { "Linux": { "Provider": "pkcs11", "KeyUri": "pkcs11:token=hkdfguard;object=tls;type=private?pin-source=file:/path/token.pin", "CertificateFile": "/path/tls.crt" } }
```

A `KeyUri` holding `pin-value` is refused, and the message leaves the URI out. Name a file only the
service can read with `pin-source=file:`, or set the PIN in the provider's own configuration.

## How the provider source works

- The provider is loaded into OpenSSL's default library context the first time it is needed, with
  `default` loaded first, and never unloaded. It must be installed for the OpenSSL your Ruby's openssl
  gem links (`ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'`). A provider that can't be
  loaded raises `CryptographicError` naming the package to install.
- The key comes from the provider's decoder (`OpenSSL::PKey.read`), so every signature is made by the
  TPM or the token. The openssl gem checks a key is private by copying it out, which a provider key
  refuses, so the loader gives that one key object its own `private?`, which answers true.
- The loader then proves possession: it signs a random challenge with the key and verifies it with the
  certificate's public key. A key the provider decodes but can't use - a TPM without the key's
  parent, a locked token - fails at load with `CryptographicError`, not at the first TLS handshake.
- The certificate alone (`require_private_key: false`) is read on any platform. A key is opened only
  on Linux; the validator refuses a `Linux` source anywhere else.

### Run the provider tests

The gem's tests against a real provider are skipped unless you name the certificate and key. They
load the certificate, sign with its key and serve a TLS handshake with it. Both files must be owned by
the account running the tests and writable by no one else.

```sh
HKDFGUARD_TEST_PROVIDER=tpm2 HKDFGUARD_TEST_PROVIDER_KEY_URI=$PWD/tls-key.pem \
HKDFGUARD_TEST_PROVIDER_CERTIFICATE=$PWD/tls.crt bundle exec rake test:options-certificate
```

For pkcs11, set `HKDFGUARD_TEST_PROVIDER=pkcs11` and the `pkcs11:` URI as the key URI.

## The Windows store and the macOS keychain

The configuration is the same as .NET's: `StoreLocation` (`LocalMachine` unless set, or
`CurrentUser`), `StoreName` (`My` unless set) and `Subject`, which is optional when `Thumbprint` is
set. The validator allows `Windows` only on Windows and `MacOS` only on macOS.

The Ruby port reads neither store. Without a `store_reader:`, `load` raises
`HkdfGuard::PlatformNotSupportedError`. On Windows and macOS, prefer exporting the certificate and
its key to a PKCS#12 file and using `File`, or terminate TLS in front of the Ruby process.

If you have your own way to read a store, give it to the loader. It is called with the source
(`:windows` or `:macos`), the store's name and its location, and returns the store's certificates as
`LoadedCertificate`s:

```ruby
store_reader = lambda do |source, store_name, store_location|
  read_my_store(source, store_name, store_location) # => [Cert::LoadedCertificate, ...]
end
loader = Cert::CertificateOptionsLoader.new(store_reader: store_reader)
certificate = loader.load(Cert::CertificateOptions.from_h("MacOS" => { "Subject" => "CN=api.example.com, O=Example" }))
```

The loader keeps the certificates whose subject matches the whole `Subject`, ignoring the case of
ASCII letters only (and the thumbprint, when pinned), and picks the one valid now - with its private
key, when one is required - that expires last. Other letters must match exactly, so a subject that
only looks like yours (`apı` with a dotless ı for `api`) doesn't match; .NET folds those letters too.
Pin a thumbprint when a store may hold certificates you didn't issue. A store reader is yours to
secure: the loader trusts what it returns.

## Pin a thumbprint

`Thumbprint` is a SHA-1 (40 hex digits) or SHA-256 (64) thumbprint. Spaces, colons, dashes and the
marks a certificate viewer copies with it are ignored, and so is case. A certificate without it is
refused with `CryptographicError`, so a file replaced with another certificate - even one for the same
name - isn't used. Pin it when you deploy a known certificate, and update it with each renewal.
