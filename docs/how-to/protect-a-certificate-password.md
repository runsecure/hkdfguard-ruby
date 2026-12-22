# Protect a certificate's password

A PKCS#12 or PEM certificate file's private key is protected by a password, and the password must
not sit beside it in plain text. Keep it as a protected secret instead: a value encrypted under your
service's key ring and bound to a name. `CertificateOptionsLoader` (`hkdfguard-options-certificate`)
reads it by that name from the protected cache you give it as `passwords:`, which decrypts it only
for the moment the key file is opened.

Any `ProtectedReadOnlyCache` can be the password source. This page covers four:

| Source | Gem | Where the protected value lives |
|---|---|---|
| `ProtectedConfiguration` | `hkdfguard-encryptedconfiguration` | `ENV`, a Hash, or flattened YAML |
| `JsonSecretsFileReadOnlyCache` | `hkdfguard-cache-jsonsecretsfile` | One JSON file of secrets, as a secrets pipeline writes it |
| `FilePerSecretCache` | `hkdfguard-cache` | A folder with one file per secret |
| `NativeSecretSource` (Linux only) | `hkdfguard-native` | A file `hkdfguard protect` wrote, wrapped under the service's KEK |

The first three hold values encrypted under a key version your key ring has. The fourth is
unwrapped by the native library itself.

## Before you start

- The application's key ring, built over the service's key file:

  ```ruby
  require "hkdfguard"

  key_ring = HkdfGuard::DataEncryptionKey::KeyRingBuilder.new
               .with_service_name("com.example.orders")
               .with_crypto_provider_factory(HkdfGuard::Native::NativeCryptoProviderFactory.new)
               .with_key_file(1, "/etc/hkdfguard/keys/com.example.orders/orders.v1.key")
               .build
  ```

  The examples on this page were checked with a ring holding a managed ephemeral key instead
  (`ManagedCryptoProviderFactory.new` and `.with_ephemeral_key(1)`). Don't protect a password with
  an ephemeral key in production: the key is gone when the process exits, and so is every value
  under it.
- `hkdfguard-options-certificate` and the gem for your password source in the application.

## 1. Choose a secret name

The name is bound into the protected value: a value stored under another name fails to decrypt. It
is also what `File.PasswordSecretName` says. Each source has its own naming rule:

- `ProtectedConfiguration`: any configuration key, such as `TLS_PFX_PASSWORD` in `ENV` or
  `Certificate:Password` in YAML. The binding ignores ASCII case; finding the key is up to the
  source (`ENV` is case-sensitive).
- `JsonSecretsFileReadOnlyCache` and `FilePerSecretCache`: 1 to 255 ASCII letters, digits, `-`, `_`
  and `.`, not starting or ending with `.`, and not a Windows device name such as `CON`. Any other
  name reads as missing.
- `NativeSecretSource`: 1 to 64 lowercase ASCII letters, digits, `.`, `_` and `-`. Uppercase is
  refused with `ArgumentError`, not folded, because the library binds the exact name.

A lowercase name such as `tls-pfx-password` suits every source except `ENV`.

## 2. Write the protected value

A protected value is `enc::v<version>::<base64>`: ciphertext under the key at `<version>`, bound to
the name with `HkdfGuard::Abstractions::ProtectedConfigurationPurpose.for(name)`. It is safe to put
in configuration or a file; the password isn't. There are two ways to write one.

**From a deployment pipeline.** A secrets pipeline encrypts the password with
`HkdfGuard::CryptoProvider::Managed::PipelineDataProtector#encrypt(password, name)` under a fresh key,
and the host wraps that key into a key file at the version the values name. The application's ring
then registers that key file at that version.

**On the host, with the application's key ring.** Run this as an account the native policy lets
open the service's key file, with the password piped in:

```ruby
name = "tls-pfx-password"
password = $stdin.read # piped in; never a command-line argument
password.chomp!
protector = key_ring.create_protector(HkdfGuard::Abstractions::ProtectedConfigurationPurpose.for(name))
protected_value = protector.encrypt(password) # wipes password
# protected_value is "enc::v1::...": store it under name, and only there.
```

> **Security:** never put the password in a command-line argument, and don't keep it in a shell
> variable longer than the one command that pipes it. `encrypt` overwrites the String it is given
> with zeros, but Ruby may have made copies along the way (reading, encoding); end the process once
> it's done. Store only the protected value.

## 3. Give the loader a password source

### From ENV, a Hash or YAML

```ruby
require "hkdfguard/encrypted_configuration"
require "hkdfguard/options/certificate"

# ENV["TLS_PFX_PASSWORD"] holds the protected value, written for the name "TLS_PFX_PASSWORD".
passwords = HkdfGuard::EncryptedConfiguration::ProtectedConfiguration.new(ENV, key_ring)
loader = HkdfGuard::Options::Certificate::CertificateOptionsLoader.new(passwords: passwords)
options = HkdfGuard::Options::Certificate::CertificateOptions.from_h(
  "File" => { "Path" => "/etc/myapp/tls.pfx", "PasswordSecretName" => "TLS_PFX_PASSWORD" }
)
certificate = loader.load(options)
```

`ProtectedConfiguration` wraps anything read with `[]`. Each lookup decrypts afresh from the source,
so a changed value takes effect at the next load. A plain value - the password itself, by mistake -
reads as missing, so the loader refuses it with `KeyNotFoundError` rather than using it.

### From a JSON secrets file

The file is one JSON object mapping each secret's name to its protected value:
`{"tls-pfx-password": "enc::v1::..."}`.

```ruby
require "hkdfguard/cache/json_secrets_file"

passwords = HkdfGuard::Cache::JsonSecretsFileReadOnlyCache.new(
  "/etc/myapp/secrets.json", HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY, key_ring,
  HkdfGuard::DataEncryptionKey::DefaultFormatProvider.new
)
loader = HkdfGuard::Options::Certificate::CertificateOptionsLoader.new(passwords: passwords)
certificate = loader.load(HkdfGuard::Options::Certificate::CertificateOptions.from_h(
  "File" => { "Path" => "/etc/myapp/tls.pfx", "PasswordSecretName" => "tls-pfx-password" }
))
```

The first lookup reads the whole file, authenticates every value in it, and keeps them, still
encrypted. A file changed afterwards is picked up by a new instance.

### From a folder of secret files

The file `/etc/myapp/secrets/tls-pfx-password` holds the protected value; a trailing newline is
ignored.

```ruby
require "hkdfguard/cache"

passwords = HkdfGuard::Cache::FilePerSecretCache.new(
  "/etc/myapp/secrets", HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY, key_ring,
  HkdfGuard::DataEncryptionKey::DefaultFormatProvider.new
)
loader = HkdfGuard::Options::Certificate::CertificateOptionsLoader.new(passwords: passwords)
```

Each secret's file is read on its first lookup and kept, still encrypted, for the life of the
instance.

Both file caches read through `TrustedFile`: a file is refused with
`HkdfGuard::UnauthorizedAccessError` unless only administrators (root), and the principals the
`KeyFileTrust` names, could have written it and every folder above it. Keep `ADMINISTRATORS_ONLY`, or
name the account or group that deploys the files - never the account the application runs as, except
on a developer machine. The certificate and key files have their own trust, the loader's
`file_trust:`.

> The examples in this section were checked with the files in a folder only the checking account
> could write, and `KeyFileTrust.new(unix_user_ids: [Process.euid])` in place of
> `ADMINISTRATORS_ONLY`.

### Several sources

Put them in a `ProtectedCacheCollection`, checked in the order added:

```ruby
passwords = HkdfGuard::Cache::ProtectedCacheCollection.new
              .add(HkdfGuard::EncryptedConfiguration::ProtectedConfiguration.new(ENV, key_ring))
              .add(HkdfGuard::Cache::FilePerSecretCache.new(
                     "/etc/myapp/secrets", HkdfGuard::SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY, key_ring,
                     HkdfGuard::DataEncryptionKey::DefaultFormatProvider.new
                   ))
```

## 4. On Linux: a password `hkdfguard protect` wrote

On Linux the native `hkdfguard` tool can wrap the password under the service's KEK, bound to a
secret name, into a file only the native library reads back. `NativeSecretSource` reads it. It needs
the native HkdfGuard library and tool, 0.9.4 or later, a KEK for the service
(`sudo hkdfguard provision -sn com.example.orders`), and an account that may run `protect`: under the
production security model, root or a member of `hkdfguard-deployers`.

Write the file into the service's folder beneath a key file root, as you would a key file:

```sh
printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.example.orders \
    -sid tls-pfx-password --secret-stdin \
    -kf /etc/hkdfguard/keys/com.example.orders/tls-pfx-password.secret -g orders
```

- The password is 1 to 256 bytes, read as it is with one trailing newline ignored. Add `--base64`,
  and pipe in base64, for a binary password or one that ends in a newline.
- `-g orders` lets the application's group read the file. Without it, only its owner can.
- `protect` writes the file only beneath a `[key_files]` root (by default `/etc/hkdfguard/keys` and
  `/var/lib/hkdfguard/keys`), and the library refuses to read one anywhere else.

Then read it:

```ruby
require "hkdfguard/native"

passwords = HkdfGuard::Native::NativeSecretSource.new("com.example.orders", {
  "tls-pfx-password" => "/etc/hkdfguard/keys/com.example.orders/tls-pfx-password.secret"
})
loader = HkdfGuard::Options::Certificate::CertificateOptionsLoader.new(passwords: passwords)
```

The constructor checks the service name, each secret name, and that each path is fully qualified. It
raises `HkdfGuard::PlatformNotSupportedError` off Linux, or when the installed library can't unwrap
secrets. It never reads the files itself. Each lookup reads the file through the native library and
unwraps the password again, so a password protected again is picked up at the next load. A name not in
the mapping reads as missing. Lookups ignore ASCII case, so a `PasswordSecretName` of
`TLS-PFX-Password` still finds `tls-pfx-password`.

On macOS and Windows there is no `hkdfguard protect`: use one of the sources in section 3. The Ruby
port doesn't read the keychain or the certificate store without a `store_reader:` of your own (see
[Open a certificate](use-certificate-options.md)).

## What the loader does with the password

`load` asks the source for the secret named by `PasswordSecretName` with `decrypt_bytes`, which
returns a `HkdfGuard::SecretBuffer`. The loader opens the key inside `with_bytes`, whose temporary copy
is wiped when the block returns, then closes the buffer. Nothing is cached by the loader; whether the
source keeps the value (encrypted) is the source's own business, as described above.

## If something goes wrong

| You see | Cause | Fix |
|---|---|---|
| `HkdfGuard::KeyNotFoundError`: the password source holds no secret named ... | The name isn't there; for `ProtectedConfiguration`, the value is plain text; for a file cache, the name breaks its naming rule or the file is missing | Store the protected value under that exact name |
| `HkdfGuard::AuthenticationTagMismatchError` | The value was written for another name, or under another key at the same version | Protect it again for this name, with the application's key |
| `HkdfGuard::KeyNotFoundError`: no key is registered for version ... | The value names a key version the ring doesn't hold | Register that key file, or protect the value again |
| `HkdfGuard::FormatError` | A value marked `enc::v` that doesn't parse: cut short or edited | Store the whole protected value again |
| `HkdfGuard::UnauthorizedAccessError` | A secrets file, or a folder above it, could have been written by an account the trust doesn't name | Fix the owner and permissions, or name the deploying account in the `KeyFileTrust` |
| `HkdfGuard::InvalidDataError` | The JSON secrets file isn't one object of names to non-empty strings | Write it as the pipeline does |
| `HkdfGuard::CryptographicError`: its password is wrong | The secret decrypted, but isn't the key file's password | Protect the right password |
| `HkdfGuard::CryptographicError`: wrong service or secret name, or the file was altered | `NativeSecretSource`: the names aren't the ones given to `protect`, or the file changed | Use the names from `protect`, or protect the password again |
| `HkdfGuard::UnauthorizedAccessError` naming a protected-secret file | `NativeSecretSource`: the file isn't beneath a `[key_files]` root, another account could replace it, or the application's account can't read it | Protect it again with `-g` and the application's group, beneath a key file root |
| `ArgumentError` naming the secret name | `NativeSecretSource`: the name has uppercase letters or other characters the rule refuses | Rename the secret, then protect it again under the new name |
