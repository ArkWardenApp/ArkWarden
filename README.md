# ArkWarden Crypto Core

The encryption that protects your files in [ArkWarden](https://arkwarden.app) is open source. This repository contains the code you can read and verify.

## What is here

| File | Purpose |
|------|---------|
| `VaultStore.swift` | Main vault encryption: key derivation, master key wrapping, file and index encryption, Keychain storage |
| `BIP39.swift` | Recovery phrase generation and word validation using the BIP-39 English wordlist |
| `VaultModels.swift` | Codable types used by the encrypted vault index (for context when reading `VaultStore.swift`) |

## What it does

- Derives a 256-bit key from your unlock pattern or recovery phrase using PBKDF2-HMAC-SHA256 with 600,000 iterations and a random per-vault salt
- Encrypts every file with AES-256-GCM
- Encrypts the vault index (categories, folders, file metadata) with ChaCha20-Poly1305
- Stores a random master key, wrapped under your pattern or recovery phrase, in the iOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
- Never stores an unwrapped master key on disk

## What is not here

This repository covers **main vault encryption only**.

- The ArkWarden app interface, onboarding, and other features are not included
- **Wing** is an optional second vault with its own pattern and files. It is not part of this repository. How Wing works is described at [arkwarden.app/wing](https://arkwarden.app/wing/) and in the [security overview](https://arkwarden.app/security/)

## How to verify

1. Read `VaultStore.swift` and `BIP39.swift`
2. Compare them against the [security overview](https://arkwarden.app/security/) and [encryption page](https://arkwarden.app/encryption/)
3. The standards named on those pages are the standards you will find in this code

## Recovery phrase note

ArkWarden uses words from the BIP-39 English wordlist. Generated phrases use distinct words and do not include a BIP-39 checksum. They are used to derive a local vault key, not to interoperate with external BIP-39 wallets.

## Reporting a problem

Email [hello@arkwarden.app](mailto:hello@arkwarden.app) with "security" in the subject.

## License

Apache License 2.0. See [LICENSE](LICENSE).

When you create the GitHub repository, choose **Apache License 2.0** in the license dropdown and GitHub will add the LICENSE file for you. If you push this folder without that step, add a LICENSE file manually.
