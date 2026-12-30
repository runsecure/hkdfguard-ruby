# Resolve configuration templates from protected caches

This page fills the `${name}` items in a template, such as a connection string or a configuration
file, with secrets from HkdfGuard's protected caches. Everything it uses is in one gem,
`hkdfguard-integration-configurationresolver`. That gem is the Ruby port of .NET's
`HkdfGuard.Integration.ConfigurationResolver`, together with the parts of
[ConfigurationResolver](https://github.com/runsecure/configurationresolver-dotnet) that it needs:
the token, the reader, the resolver and the value-provider contract.

Any `ProtectedReadOnlyCache` can supply the values:

- a `ProtectedCache`, a `ProtectedCacheCollection`, a `FilePerSecretCache` or a
  `JsonSecretsFileReadOnlyCache`
- a `ProtectedConfiguration` over a Hash, `ENV` or flattened YAML
- a remote secret store's cache: `AwsSecretsManagerSecretCache`, `AzureKeyVaultSecretCache`,
  `GoogleSecretManagerSecretCache` or `HashiCorpVaultSecretCache`

## 1. Install

```ruby
gem "hkdfguard"
gem "hkdfguard-integration-configurationresolver"
```

Add the gem for your cache too, such as `hkdfguard-cache-hashicorpvault`. Everything below is in
`HkdfGuard::Integration::ConfigurationResolver`; the examples call it `CR`:

```ruby
require "hkdfguard/integration/configuration_resolver"

CR = HkdfGuard::Integration::ConfigurationResolver
```

The examples need a key ring. In production it is built over the service's key file:

```ruby
require "hkdfguard"

key_ring = HkdfGuard::DataEncryptionKey::KeyRingBuilder.new
             .with_service_name("com.example.orders")
             .with_crypto_provider_factory(HkdfGuard::Native::NativeCryptoProviderFactory.new)
             .with_key_file(1, "/etc/hkdfguard/keys/com.example.orders/orders.v1.key")
             .build
```

The examples on this page were checked with a ring holding a managed ephemeral key instead
(`ManagedCryptoProviderFactory.new` and `.with_ephemeral_key(1)`), which needs no native library.

## 2. Resolve a template

A template's key is the cache's name for the value, unchanged. For a remote cache that includes the
`secret#key` form, so `${app-config#password}` is the `password` key of the secret `app-config`.

```ruby
# secrets is any ProtectedReadOnlyCache, such as a HashiCorpVaultSecretCache.
template = "Host=db.internal;Username=${app-config#user};Password=${app-config#password}"

token = CR::DefaultToken.new
reader = CR::ConfigurationItemReader.new(token)
reader.read_keys(template)

resolver = CR::ConfigurationResolverBuilder.new
             .with_token(token)
             .with_reader(reader)
             .add_protected_cache(secrets)
             .build

connection_string = HkdfGuard::SecretBuffer.new(1024)
begin
  length = resolver.resolve(template, connection_string)
  connection_string.with_bytes(0, length) { |text| connect(text) } # a copy, wiped when the block returns
ensure
  connection_string.close
end
```

`resolve` writes the resolved text into the `SecretBuffer` from its start, as UTF-8, and returns the
number of bytes written. The rest of the buffer is left as it was.

The resolver looks up only the keys the reader read from the template. Read the template from a
trusted source, since it decides which secrets are revealed. Each `resolve` uses the keys of the
reader's most recent read. Write `$${name}` for the literal text `${name}`.

What can go wrong:

- A key the reader didn't read raises `CR::ConfigurationKeyError` with `error` set to
  `CR::ConfigurationKeyErrorCode::NOT_ALLOWED`. No cache is asked for it.
- A key no cache has raises `CR::ConfigurationKeyError` with `error` set to
  `CR::ConfigurationKeyErrorCode::NOT_FOUND`.
- A destination that is too small raises `CR::DestinationTooSmallError`, an `ArgumentError`. There
  is no call that sizes the result up front: give a buffer with room to spare, or let a
  `ResolvingProtectedCacheCollection` (section 4) size it.
- A cache's own exception, such as a remote store refusing access, propagates unchanged.

A `ConfigurationKeyError`'s message holds only the item's position (`source_index`, a byte index into
the UTF-8 template) and the error, so it is safe to log. Its `key` comes from the template; treat it as
untrusted before logging it.

> **Security:** Each value is decrypted into a `SecretBuffer`, copied into the destination, and
> wiped. It never becomes a String. If resolving fails, the resolver wipes the whole destination. A
> template passed as a String is copied to binary for reading, and the copy is wiped, but your String
> isn't; pass a `SecretBuffer` for a template that holds secrets itself.

### Prefetch from a remote cache

The Ruby port has no asynchronous lookups. The first time a remote cache is asked for a secret, it
fetches it, and the lookup blocks until the fetch returns. To keep the fetches out of `resolve`, ask
the cache for each of the reader's keys first. The cache keeps every value it fetches, encrypted, so
`resolve` then reads only from memory:

```ruby
provider = CR::ProtectedCacheValueProvider.new(secrets)
provider.prefetch(reader) # or a list of keys
resolver = CR::ConfigurationItemResolver.new(token, reader, provider)
```

Prefetching asks for each key once. A key the cache doesn't have is skipped then, and reported by
`resolve`. For a local cache, prefetching does nothing useful and you can leave it out.

## 3. Combine it with other providers

Pass several providers, highest priority first. The first one that has a key supplies its value. A
provider that has the key but whose value doesn't fit ends the lookup with a
`DestinationTooSmallError`; it doesn't fall through to a lower-priority provider.

For a provider over settings that aren't secret, subclass `CR::ValueProviderBase` and define
`try_get_bytes` and the protected `find_byte_count`:

```ruby
# Values that aren't secret, from a Hash of Strings.
class SettingsValueProvider < CR::ValueProviderBase
  def initialize(settings)
    super()
    @settings = settings
  end

  # Writes key's UTF-8 value into destination (a SecretBuffer) at offset.
  def try_get_bytes(key, destination, offset)
    value = @settings[key]&.b
    return [CR::ValueStatus::NOT_FOUND, 0] if value.nil?
    return [CR::ValueStatus::DESTINATION_TOO_SMALL, 0] if value.bytesize > destination.bytesize - offset

    destination.write(value, offset)
    [CR::ValueStatus::FOUND, value.bytesize]
  end

  protected

  def find_byte_count(key) = @settings[key]&.bytesize
end

settings = SettingsValueProvider.new("db-host" => "db.internal")
resolver = CR::ConfigurationItemResolver.new(token, reader, CR::ProtectedCacheValueProvider.new(secrets), settings)
```

With the builder, call `add_value_provider(settings)` after `add_protected_cache(secrets)`.

The builder, and `ConfigurationItemResolver.new` as keywords, take two more settings:

- `ignore_unresolvable_placeholders` (`ignore_unresolvable_placeholders:`): an allowed key no
  provider has is copied unchanged, `${` and `}` included, rather than raising `NOT_FOUND`. A key that
  isn't allowed still raises `NOT_ALLOWED`.
- `with_max_resolution_depth(n)` (`max_resolution_depth:`): at 1, the default, values are inserted
  exactly as they are. At 2, the items in each value are resolved too, and so on. Their keys must
  also be allowed, so read them into the reader (`read_keys_all` reads several texts). A value that
  leads back to its own key raises `ConfigurationKeyError` with `CYCLE`.

## 4. Keep templates in the caches themselves

`CR::ResolvingProtectedCacheCollection` resolves templates for you, on lookup. It works like
`ProtectedCacheCollection`: you add sources, and it checks them in the order added. Add the source
that holds your templates with `add_template_source`, and every other source with `add`. When a
value found in a template source holds items, the collection resolves them from every source,
encrypts the result under your key ring, and caches it. Later lookups only decrypt the cached result.
A value without items, or one from a source added with `add`, is answered by its source, unchanged.

Because the collection is itself a `ProtectedReadOnlyCache`, anything that reads a cache can read
resolved templates without knowing they were templates:

```ruby
# key_ring is your application's KeyRing. local holds, say, the encrypted value
# "Host=db.internal;Username=${app-config#user};Password=${app-config#password}"
# under the name "orders.connection-string"; vault is a HashiCorpVaultSecretCache.
secrets = CR::ResolvingProtectedCacheCollection.new(key_ring)
            .add_template_source(local)
            .add(vault)

connection_string = secrets.decrypt_bytes("orders.connection-string") # a SecretBuffer, or nil
begin
  connection_string&.with_bytes { |text| connect(text) }
ensure
  connection_string&.close
end
```

`max_decrypted_length(name)` gives an upper bound on the value's length, resolving the template if
it isn't cached yet. `decrypt(name)` gives it as a UTF-8 String you should wipe
(`HkdfGuard::ArrayUtility.zero_memory`); prefer `decrypt_bytes`.

Items can also come from value providers that are asked after every source, for values that aren't
secret. A provider's values are used only in templates, never answered by name:

```ruby
secrets = CR::ResolvingProtectedCacheCollection.new(key_ring)
            .add_template_source(local)
            .add(vault)
            .add_value_provider(settings)
```

> **Security:** A template can name any value in any source, so whoever can write a template can
> have any secret put into it. Only a value from a source added with `add_template_source` is read
> as a template; a value from any other source is returned as it is, `${...}` included. Use
> `add_template_source` only for a source whose every value your deployment writes, such as a
> `FilePerSecretCache` or `JsonSecretsFileReadOnlyCache`, and not for a store that other teams or
> systems can write to. This differs from .NET, where every source's values are templates. In a
> template source, `$${name}` reads as `${name}`; a plain source's value keeps its `$$`.

Some things to know:

- **Resolved values are kept until you invalidate them.** A value a template uses can change, for
  example through a `ProtectedCache#add_or_update` or a rotated remote secret. When it does, call
  `invalidate(name)` with the template's name, or `clear`. The next lookup resolves it again. A
  resolution already under way when you call either doesn't cache its result. When the ring retires
  the key a resolved value is under, the next lookup resolves the template again.
- **Names match exactly**, so `Db` and `db` are kept apart, even though HkdfGuard's caches otherwise
  ignore ASCII case. `invalidate(name)` forgets every spelling that differs only in ASCII case, and
  at most eight (`MAX_CACHED_SPELLINGS`) are kept at once: a ninth makes the oldest be resolved
  again on its next lookup.
- **Add every source and provider before the first lookup.**
- **Items are resolved one level deep.** An item whose value is itself a template inserts that
  template's text unresolved.
- **A template that names a missing value raises** `ConfigurationKeyError` on lookup, rather than
  reporting the template's name missing. A template that resolves to nothing is reported missing, as
  an empty value can't be cached.
- **Each spelling of a name is its own entry.** The collection caches a resolved value under the
  exact name looked up, so `Db` and `db` are resolved and cached apart, even though HkdfGuard's
  caches otherwise ignore ASCII case. Whether a spelling finds a value at all is up to the source.
- **A source that raises fails the lookup**, as in `ProtectedCacheCollection`. Add local sources
  before remote ones.
- **Resolved values are capped** at `max_resolved_length` bytes, 1 MiB by default. A longer one
  raises `HkdfGuard::InvalidOperationError`. Set it, and the token, with the keyword arguments
  `ResolvingProtectedCacheCollection.new(key_ring, token: ..., max_resolved_length: ...)`.

## Values as strings

`ValueProvider#try_get_value` returns a value as a String, which can't be wiped reliably. The resolver
never calls it, and `ProtectedCacheValueProvider` raises `HkdfGuard::InvalidOperationError` if
anything else does. When a caller truly needs strings, opt in:

```ruby
provider = CR::ProtectedCacheValueProvider.new(secrets, allow_string_values: true)
```

## Differences from .NET

- **UTF-8 into a `SecretBuffer`.** Ruby has no char buffer to write into, so values are written as
  UTF-8 bytes into a `HkdfGuard::SecretBuffer`, and there is one `resolve`. A template may be a
  String, which is read as UTF-8, binary UTF-8 bytes, or a `SecretBuffer`. `TryGetChar` is
  `try_get_bytes`, and an item's `source_index` is a byte index into the UTF-8 template.
- **Arrays, not out parameters.** `try_get_bytes` returns `[status, bytes written]` and
  `try_get_value` returns `[status, value]`, where `status` is a `CR::ValueStatus` constant.
  `ValueProviderBase`'s `TryGetByteCount` is the protected `find_byte_count`, returning the count or
  `nil`.
- **Errors.** `ConfigurationKeyException` is `ConfigurationKeyError`, and its `ConfigurationKeyError`
  enum is `ConfigurationKeyErrorCode`, whose values are the .NET names (`"NotFound"`), so messages read
  as .NET's do. The destination's `ArgumentException` is `DestinationTooSmallError`, an
  `ArgumentError`. `ArgumentNullException` is `ArgumentError`, and `InvalidOperationException` is
  `HkdfGuard::InvalidOperationError`.
- **Ruby names.** Methods are snake_case, and `init` properties are keyword arguments. The resolver
  needs only a reader's keys (the `CR::KeyReader` module); `ConfigurationItemReader` reads them with
  `read_keys`, `read_keys_from` (an IO, with an optional `encoding:` and byte order mark detection)
  and `read_keys_all`. `AddProtectedCache` is a method of the builder.
- **No asynchronous members.** `PrefetchAsync` is `prefetch`, taking a reader or a list of keys, and
  the collection's lookups are `decrypt`, `decrypt_bytes` and `max_decrypted_length`, each of which
  blocks while a remote source fetches.
- **Template sources are explicit.** A source is a template source only when added with
  `add_template_source`.
- Only the parts of ConfigurationResolver this integration uses are ported. The file-secret,
  environment-variable and dictionary providers, `StringValueProviderBase`, and the
  Microsoft.Extensions.Configuration support are not.
