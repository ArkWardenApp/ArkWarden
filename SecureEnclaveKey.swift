import Foundation
import CryptoKit
import Security

/// Manages the Secure Enclave key pair used to device-bind the pattern-derived
/// wrapping key.
///
/// Construction:
///   The SE holds a non-extractable P-256 private key. A software P-256 key pair
///   is generated once at setup; its private key is discarded immediately and
///   only its public key is persisted ("vault.se.peer.public"). The wrapping
///   secret is ECDH(SE private, stored peer public), which is deterministic and
///   stable across unlocks. The peer public key is not a secret: it is useless
///   without the SE private key, which never leaves the Enclave.
///
/// The SE key is a device-binding factor, not an auth factor. It must NEVER be
/// created with `.biometryCurrentSet` or any biometry flag: enrolling a new
/// face or fingerprint would invalidate the key and permanently destroy the
/// pattern-wrapped master key. Biometric unlock is a separate, optional second
/// factor in the app and does not use this key.
enum SecureEnclaveKey {

    /// Gates creation of new v2 material. Vaults already at v2 keep unlocking
    /// through the marker-driven read paths regardless.
    static let featureEnabled = true

    private static let service           = "com.arkwarden.vault"
    private static let peerPublicAccount = "vault.se.peer.public"
    private static let applicationTag    = Data("com.arkwarden.vault.se.wrap".utf8)

    /// False on hardware without a Secure Enclave. Simulators that emulate the
    /// Enclave return true; those that do not fall back to v1.
    static var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    // MARK: - Load / create

    /// Returns the SE private key, creating it (and the peer public key) on
    /// first call. Idempotent. Returns nil when the SE is unavailable or any
    /// step fails; callers then stay on the v1 path.
    @discardableResult
    static func loadOrCreate() -> SecKey? {
        guard isAvailable else { return nil }
        let key: SecKey
        if let existing = loadPrivateKey() {
            key = existing
        } else if let created = createPrivateKey() {
            key = created
        } else {
            return nil
        }
        // The key alone is not usable for wrapping: ECDH also needs the peer
        // public key. Treat "key exists but no peer can be ensured" as failure
        // so callers never stamp v2 against half-created material.
        guard ensurePeerPublic() else { return nil }
        return key
    }

    /// ECDH(SE private, stored peer public) via the X9.63 SHA-256 KDF,
    /// requesting exactly 32 bytes. Returns nil when the SE key or the peer
    /// public key is missing or the exchange fails. The HKDF input layout
    /// depends on this output being exactly 32 bytes; do not change the
    /// algorithm without updating that layout.
    static func sharedSecret() -> Data? {
        guard let privateKey = loadPrivateKey(),
              let peerPublic = loadPeerPublicKey() else { return nil }
        let params: [String: Any] = [
            SecKeyKeyExchangeParameter.requestedSize.rawValue as String: 32
        ]
        var error: Unmanaged<CFError>?
        guard let shared = SecKeyCopyKeyExchangeResult(
            privateKey,
            .ecdhKeyExchangeStandardX963SHA256,
            peerPublic,
            params as CFDictionary,
            &error
        ) as Data? else { return nil }
        guard shared.count == 32 else { return nil }
        return shared
    }

    /// Removes the SE private key AND the stored peer public key.
    static func delete() {
        let keyQuery: [String: Any] = [
            kSecClass as String:              kSecClassKey,
            kSecAttrApplicationTag as String: applicationTag
        ]
        SecItemDelete(keyQuery as CFDictionary)

        let peerQuery: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: peerPublicAccount
        ]
        SecItemDelete(peerQuery as CFDictionary)
    }

    // MARK: - Private

    private static func loadPrivateKey() -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String:              kSecClassKey,
            kSecAttrApplicationTag as String: applicationTag,
            kSecAttrKeyType as String:        kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String:          true
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        // Should always be a SecKey given the query; nil on anything else,
        // which callers treat as "SE unusable" instead of crashing the
        // unlock path.
        guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        return (result as! SecKey)
    }

    private static func createPrivateKey() -> SecKey? {
        // .privateKeyUsage only. No biometry flags, ever; see the type comment.
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            &accessError
        ) else { return nil }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String:       kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String:       kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String:    true,
                kSecAttrApplicationTag as String: applicationTag,
                kSecAttrAccessControl as String:  access
            ]
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }

    /// Generates the software peer key pair on first call, persists only the
    /// public key, and lets the private key go out of scope unused. Returns
    /// true when a peer public key exists in the Keychain afterwards.
    private static func ensurePeerPublic() -> Bool {
        if readPeerPublicData() != nil { return true }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String:       kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256
        ]
        var error: Unmanaged<CFError>?
        guard let softwarePrivate = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let softwarePublic = SecKeyCopyPublicKey(softwarePrivate),
              let publicData = SecKeyCopyExternalRepresentation(softwarePublic, &error) as Data?
        else { return false }
        // softwarePrivate is discarded here, never persisted and never used.
        return writePeerPublicData(publicData)
    }

    private static func loadPeerPublicKey() -> SecKey? {
        guard let data = readPeerPublicData() else { return nil }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String:  kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateWithData(data as CFData, attributes as CFDictionary, &error)
    }

    private static func readPeerPublicData() -> Data? {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: peerPublicAccount,
            kSecReturnData as String:  true,
            kSecMatchLimit as String:  kSecMatchLimitOne
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    private static func writePeerPublicData(_ data: Data) -> Bool {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: peerPublicAccount
        ]
        let update: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        }
        return updateStatus == errSecSuccess
    }
}
