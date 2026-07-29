import Foundation
import CryptoKit
import Security

/// Non-extractable Secure Enclave P-256 key used to device-bind the pattern
/// wrapping key.
///
/// A software P-256 key pair is generated once; only the public key is stored
/// ("vault.se.peer.public"). The private key is discarded. The wrapping secret
/// is ECDH(SE private, stored peer public).
///
/// Do not create this key with biometry flags. Biometry enrollment would
/// invalidate it and make the pattern wrap unrecoverable.
enum SecureEnclaveKey {

    private static let service           = "com.arkwarden.vault"
    private static let peerPublicAccount = "vault.se.peer.public"
    private static let applicationTag    = Data("com.arkwarden.vault.se.wrap".utf8)

    /// True when a Secure Enclave (or Simulator emulation) is available.
    static var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    // MARK: - Load / create

    /// Returns the SE private key, creating it and the peer public key if needed.
    /// Returns nil when the SE is unavailable or setup fails.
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
        guard ensurePeerPublic() else { return nil }
        return key
    }

    /// ECDH(SE private, peer public) via X9.63 SHA-256 KDF, 32 bytes.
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

    /// Removes the SE private key and the stored peer public key.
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
        guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        return (result as! SecKey)
    }

    private static func createPrivateKey() -> SecKey? {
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
