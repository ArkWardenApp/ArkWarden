# ArkWarden Crypto Core

The encryption that protects files in [ArkWarden](https://arkwarden.app) is open source. This repository contains the main-vault cryptographic and encrypted-storage code that can be read and verified.

## Scope

This is an **extract**, not the full application. It covers key derivation, Secure Enclave wrapping and migration, recovery-phrase handling, the authenticated file envelope, legacy-file migration, and encrypted index storage.

The [Wing](https://arkwarden.app/wing/) second vault, recovery workflow, backup, application orchestration, other features, and all UI are not included. Where shared application code selects between the main vault and Wing, the published copy keeps the main-vault path. Other documented transforms adapt app-only model names and remove references to omitted features; the cryptographic and storage behaviour is unchanged.

The broader security design is described in the [security overview](https://arkwarden.app/security/).

## Storage protections

New vaults receive the latest file protection from the start. Files created with
an earlier release are upgraded automatically after you unlock ArkWarden. The
upgrade happens safely, one file at a time, and the original remains available
until the protected replacement is ready.

ArkWarden keeps a protected spare copy of your file list. If the main copy is
damaged, the app uses the spare and checks it against the encrypted files still
on your device. Missing files are restored to the list when possible. If the
list cannot be restored safely, ArkWarden opens its recovery flow instead of
showing an empty vault.

The published code shows the authenticated file format, safe file upgrade,
index states and spare-index handling. The screens and application workflow
built around them are not included.

## Published files

| File | Purpose |
|---|---|
| `VaultStore.swift` | Key derivation, master-key wrapping, Keychain storage, file encryption, index encryption and legacy migration |
| `BlobEnvelope.swift` | The authenticated v2 file format, additional authenticated data and sealed file metadata |
| `SecureEnclaveKey.swift` | The non-extractable P-256 Secure Enclave key used to bind pattern unlock to the device |
| `BIP39.swift` | Recovery-phrase generation and the BIP-39 English word list |
| `VaultModels.swift` | Codable shapes stored in the encrypted main-vault index |

## Security properties visible in the code

The code makes the following storage properties directly reviewable:

1. **Key changes report persistence failure.** `changePattern` checks each write, and `storeWrapAndHash` restores the previous wrap if the paired hash write fails.
2. **Index damage is not an empty vault.** `loadIndexResult` returns distinct `.missing`, `.ok` and `.damaged` states. It tries the last-known-good spare before returning `.damaged`; `saveIndex` throws when the new primary cannot be written. The application response to `.damaged` is outside this extract.
3. **Legacy key wraps are upgraded.** `migrateMainWrapIfNeeded` stages new wrap material and uses the version marker as the commit point, so interruption leaves an openable construction.
4. **The recovery word source is complete.** `BIP39.swift` contains the 2,048-word BIP-39 English list. ArkWarden recovery phrases use those words but intentionally do not use the BIP-39 wallet checksum format.
5. **Authenticated files are bound to their identity.** Metadata and content use separate AES-256-GCM boxes. Their additional authenticated data includes a domain separator, the file UUID and the format version, so moving ciphertext to another UUID fails authentication. Existing legacy files are upgraded automatically after unlock, one at a time, through an atomic rename. Each file gains this identity binding when its migration succeeds.

## Authenticated file protection

Each protected file contains encrypted metadata and encrypted content. Both are
authenticated and bound to the file's unique identity, so encrypted data moved
to a different file identity will not open.

ArkWarden can read files created with the earlier format while upgrading them
safely. Each upgrade is committed only after the protected replacement is
ready, so an interrupted upgrade leaves the original readable.

## Key protection

- A random 256-bit master key encrypts vault material.
- Unlock patterns and recovery phrases are processed with PBKDF2-HMAC-SHA256 using 600,000 iterations and a random per-vault salt.
- On supported devices, pattern wrapping incorporates a non-extractable Secure Enclave ECDH secret through HKDF-SHA256.
- The recovery-phrase wrap remains independent of the Secure Enclave so it can unlock the vault on another device.
- Wrapped keys and salts use the iOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
- An unwrapped master key is never stored on disk.

## How to verify

1. Read `VaultStore.swift`, `BlobEnvelope.swift`, `SecureEnclaveKey.swift`, `BIP39.swift`, and `VaultModels.swift`.
2. Compare the implementation with the [security overview](https://arkwarden.app/security/) and [encryption page](https://arkwarden.app/encryption/).
3. Check the release tag to see which App Store version this extract represents.

## Reporting a problem

Email [hello@arkwarden.app](mailto:hello@arkwarden.app) with “security” in the subject.

## License

Apache License 2.0. See [LICENSE](LICENSE).
