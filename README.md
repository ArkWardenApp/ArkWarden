# ArkWarden Crypto Core

The code that encrypts your files in
[ArkWarden](https://arkwarden.app) is open source.

This repository contains the exact Swift package compiled into the app. It
covers encryption and key protection, not the complete ArkWarden application.

Recovery phrases are created and validated in the app as part of the unlock
experience. This package uses them to protect and recover the vault key.

## What is included

- Encryption for file contents and file details
- Encryption for the vault index
- Protection of the vault key with your pattern or recovery phrase
- iOS Keychain storage and Secure Enclave protection

If your vault contains files added by an earlier version of ArkWarden, their
encryption is upgraded automatically.

## Source files

| File | Responsibility |
|---|---|
| `KeyDerivation.swift` | Creates encryption keys from a pattern or recovery phrase |
| `FileEncryption.swift` | Encrypts file contents and file details |
| `IndexEncryption.swift` | Encrypts the vault index |
| `MasterKeyProtection.swift` | Protects the vault key and stores it through the iOS Keychain |
| `SecureEnclaveKey.swift` | Adds device-bound protection to pattern unlock |

## Used in ArkWarden

ArkWarden compiles this package directly into the app, so the code here is the
code that runs.

The package requires Swift 6.1 or later and targets iOS 18 or later. Learn more
from ArkWarden's
[security overview](https://arkwarden.app/security/) and
[encryption page](https://arkwarden.app/encryption/).

## Reporting a security issue

Email [hello@arkwarden.app](mailto:hello@arkwarden.app) with "security" in the
subject.

## License

Apache License 2.0. See [LICENSE](LICENSE).
