# ArkWarden Crypto Core

The encryption that protects your files in [ArkWarden](https://arkwarden.app) is open source. This repository contains the code you can read and verify.

## Scope

This repository publishes ArkWarden's cryptographic core: key derivation, Secure Enclave wrapping and its migration, recovery-phrase handling, and file and index encryption.

It is an **extract**, not the full app. Everything built on top of this core is not included: the [Wing](https://arkwarden.app/wing/) second vault, other app features, and all UI. Where a function in the app takes a parameter to select between the main vault and Wing, the published copy keeps the main-vault path only. Nothing else is rewritten: the code below is the app's own code with those parts removed.

Because omissions are deliberate, they are stated rather than left to inference. What *is* here is the whole path a file takes from your unlock pattern to encrypted bytes on disk, including how existing vaults are upgraded.

The security design is documented in full in the [security overview](https://arkwarden.app/security/).

## What is here

| File | Purpose |
|------|---------|
| `VaultStore.swift` | Key derivation, master key wrapping, wrap versioning and migration, file and index encryption, Keychain storage |
| `SecureEnclaveKey.swift` | Non-extractable P-256 Secure Enclave key used to device-bind the pattern wrapping key |
| `BIP39.swift` | Recovery phrase generation and word validation using the BIP-39 English wordlist |
| `VaultModels.swift` | Codable types describing the encrypted vault index. Written to match the app's on-disk shapes, for context when reading `VaultStore.swift` |

## What it does

- Derives a 256-bit key from your unlock pattern or recovery phrase using PBKDF2-HMAC-SHA256 with 600,000 iterations and a random per-vault salt
- On devices with a Secure Enclave, mixes the pattern-derived key with a non-extractable Enclave ECDH secret through HKDF-SHA256, so pattern unwrap and pattern-hash verification both require that physical device
- Encrypts every file with AES-256-GCM
- Encrypts the vault index (categories, folders, file metadata) with ChaCha20-Poly1305
- Stores a random master key, wrapped under your pattern or recovery phrase, in the iOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
- Leaves the recovery-phrase wrap unbound from the Secure Enclave, so recovery and restore to a new device remain possible
- Never stores an unwrapped master key on disk
- Never stores vault files in the Secure Enclave. The Enclave holds one P-256 key used only to bind the pattern wrapping key

## Upgrading an existing vault

Vaults created before Secure Enclave wrapping are upgraded automatically, with no user action and no re-encryption of files:

- `vault.wrap.version` records which construction a vault uses: absent or `1` for the pattern-derived key alone, `2` for the Secure Enclave mix
- `migrateMainWrapIfNeeded` runs at the next successful pattern unlock, when the master key is already in hand
- The new wrap is written to `.next` side accounts first. The version marker is the single atomic switch that makes it live, so an interruption at any point leaves a vault that still opens
- The master key itself never changes, so no file is re-encrypted
- Reads prefer the material that actually unwraps. If the marker and the stored material disagree, which can happen when an older build writes to a newer vault, the marker is corrected rather than trusted

## How to verify

1. Read `VaultStore.swift`, `SecureEnclaveKey.swift`, and `BIP39.swift`
2. Compare them against the [security overview](https://arkwarden.app/security/) and [encryption page](https://arkwarden.app/encryption/)
3. The standards named on those pages are the standards you will find in this code

## Recovery phrase note

ArkWarden uses words from the BIP-39 English wordlist. Generated phrases use distinct words and do not include a BIP-39 checksum. They are used to derive a local vault key, not to interoperate with external BIP-39 wallets.

Because the pattern wrap is device-bound through the Secure Enclave, the recovery phrase is the path onto a new device.

## Reporting a problem

Email [hello@arkwarden.app](mailto:hello@arkwarden.app) with "security" in the subject.

## License

Apache License 2.0. See [LICENSE](LICENSE).
