# Shared fixtures

Copied unedited from their source repositories. Never edit them: replace them with a newer copy,
and update this table, only when the source changes.

| File | Copied from | Source commit | What it pins |
|---|---|---|---|
| `aead-sessions-v1-vectors.json` | `hkdfguard-native-mac/docs/specs/` (identical in the Linux and Windows native repos and in `hkdfguard-dotnet`) | `1e5de1c` | The value form, both AEADs, the ChaCha20-Poly1305 key derivation, and the refusals every port and the native library share |
| `corpus-dotnet-0.9.2.json` | `hkdfguard-dotnet/test/HkdfGuard.DataEncryptionKey.Test/Compatibility/` | `d3d2c76` (generated at `c2fab4f`) | Values .NET wrote before the value-form change; every release must read each one back |
