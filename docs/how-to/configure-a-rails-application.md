# Configure a Rails application

.NET registers HkdfGuard with its dependency injection container (`HkdfGuard.DependencyInjection`).
Ruby has no equivalent, so a Rails application builds the key ring once, in an initializer, and keeps
it for the life of the process.

## Settings

`config/hkdfguard.yml`, read with `config_for`. The keys are the .NET section's, so the same settings
serve both:

```yaml
production:
  ServiceName: com.example.orders
  KeyFiles:
    - Version: 1
      Path: /etc/hkdfguard/keys/com.example.orders/orders.v1.key
  EphemeralKeys: [2]
```

`snake_case` keys (`service_name`, `key_files`) work too.

## The initializer

`config/initializers/hkdfguard.rb`:

```ruby
require "hkdfguard"
require "hkdfguard/options"
require "hkdfguard/encrypted_configuration"

options = HkdfGuard::Options::HkdfGuardOptions.from_h(Rails.application.config_for(:hkdfguard), strict: true).validate!

HKDFGUARD_RING = options.apply_to(HkdfGuard::DataEncryptionKey::KeyRingBuilder.new)
                        .with_crypto_provider_factory(HkdfGuard::Native::NativeCryptoProviderFactory.new)
                        .build
at_exit { HKDFGUARD_RING.close }

# Configuration whose secrets are stored encrypted: ENV here, or any Hash.
HKDFGUARD_SECRETS = HkdfGuard::EncryptedConfiguration::ProtectedConfiguration.new(ENV, HKDFGUARD_RING)
```

`validate!` raises `HkdfGuard::Options::ValidationError`, listing every problem, so a bad setting
stops the application at boot rather than at the first secret it reads.

On Windows, an application whose rings hold more than two or three keys at once (key files and
native ephemeral keys together) makes room for their locked memory first, above the ring:

```ruby
# SessionMaxSessions, plus the native ephemeral keys held at once; does nothing on Linux and macOS
HkdfGuard::Native::Interop::SessionMemory.reserve(8 + 2)
```

See "Locked session memory on Windows" in the README for how to count.

## Reading a secret

```ruby
secret = HKDFGUARD_SECRETS.decrypt_bytes("ORDERS_DATABASE_PASSWORD") # a SecretBuffer, or nil
begin
  secret.with_bytes { |password| connect(password) } # a copy, wiped when the block returns
ensure
  secret&.close
end
```

Read a secret where it's used, and close it there. Don't copy secrets into `Rails.configuration` or
another long-lived object: a String there can't be wiped (see "What Ruby can't promise" in the README).
`database.yml` is evaluated as ERB, and whatever it returns becomes a String Rails keeps, so a
database password is better given to the adapter in code than written into `database.yml`.

## Forking servers

A ring's ephemeral key rotation runs on a thread, and threads don't survive a `fork`; nor does the
native library promise that key handles opened in one process work in its children. A ring built
before a fork refuses to encrypt in the child (`HkdfGuard::InvalidOperationError`), and so does a
managed key: each process would count the key's encryptions separately. Decryption still works.
With Puma in cluster mode (or Unicorn), build the ring in each worker, after the fork:

```ruby
# config/initializers/hkdfguard.rb
module HkdfGuardSetup
  class << self
    attr_reader :ring, :secrets

    def build!
      config = Rails.application.config_for(:hkdfguard)
      options = HkdfGuard::Options::HkdfGuardOptions.from_h(config, strict: true).validate!
      @ring = options.apply_to(HkdfGuard::DataEncryptionKey::KeyRingBuilder.new)
                     .with_crypto_provider_factory(HkdfGuard::Native::NativeCryptoProviderFactory.new)
                     .build
      @secrets = HkdfGuard::EncryptedConfiguration::ProtectedConfiguration.new(ENV, @ring)
      at_exit { @ring.close }
    end
  end
end

# config/puma.rb
on_worker_boot { HkdfGuardSetup.build! }
```

Validating the settings in the master too (`from_h(..., strict: true).validate!` without building)
still fails a bad deployment at boot.

`strict: true` refuses a key `from_h` doesn't know, such as a misspelled `EphemeralKeyStorag`, which
would otherwise leave that setting at its default. It also refuses one option given under two
spellings, such as `EphemeralKeyStorage` and `ephemeral_key_storage` (from a YAML file merged with
`ENV`, say). Without it, `from_h` ignores such keys, as .NET's binder does, after a warning (through
`logger:` as events 100 and 101, or to standard error); of two spellings, the first counts.

## Development

Without the native library, an in-memory key:

```ruby
factory = if Rails.env.production?
            HkdfGuard::Native::NativeCryptoProviderFactory.new
          else
            HkdfGuard::CryptoProvider::Managed::ManagedCryptoProviderFactory.new
          end
```

with `EphemeralKeys: [1]` and no `KeyFiles` in the development settings. Values encrypted under an
ephemeral key can't be read after a restart; that is what it is for.
