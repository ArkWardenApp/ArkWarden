import Foundation
import CryptoKit
import Security

/// Identifiers used to persist one Secure Enclave key and its peer public key.
public struct SecureEnclaveKeyConfiguration {
    public let service: String
    public let peerPublicAccount: String
    public let applicationTag: Data

    public init(
        service: String,
        peerPublicAccount: String,
        applicationTag: Data
    ) {
        self.service = service
        self.peerPublicAccount = peerPublicAccount
        self.applicationTag = applicationTag
    }
}

nonisolated protocol SecureEnclaveDeletionClient {
    func deletePrivateKey(applicationTag: Data) -> KeychainDeleteResult
    func deletePeerPublic(
        service: String,
        account: String
    ) -> KeychainDeleteResult
}

private nonisolated struct SecuritySecureEnclaveDeletionClient:
    SecureEnclaveDeletionClient {
    func deletePrivateKey(applicationTag: Data) -> KeychainDeleteResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: applicationTag
        ]
        return result(for: SecItemDelete(query as CFDictionary))
    }

    func deletePeerPublic(
        service: String,
        account: String
    ) -> KeychainDeleteResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        return result(for: SecItemDelete(query as CFDictionary))
    }

    private func result(for status: OSStatus) -> KeychainDeleteResult {
        switch status {
        case errSecSuccess:
            return .deleted
        case errSecItemNotFound:
            return .notFound
        default:
            return .failed(status)
        }
    }
}

/// A configured Secure Enclave key used to derive a stable device-bound secret.
///
/// The private key is a permanent, non-extractable P-256 key. The peer public
/// key is stored with `WhenUnlockedThisDeviceOnly` protection. The key uses
/// `.privateKeyUsage` without biometry or user-presence flags, so biometric
/// enrollment changes cannot invalidate encrypted vault material.
@MainActor
public struct SecureEnclaveKey {
    /// Controls creation of new device-bound material. Existing material can
    /// still be read when this is false.
    public static let featureEnabled = true

    private let configuration: SecureEnclaveKeyConfiguration
    private let deletionClient: any SecureEnclaveDeletionClient

    public init(configuration: SecureEnclaveKeyConfiguration) {
        self.configuration = configuration
        self.deletionClient = SecuritySecureEnclaveDeletionClient()
    }

    init(
        configuration: SecureEnclaveKeyConfiguration,
        deletionClient: any SecureEnclaveDeletionClient
    ) {
        self.configuration = configuration
        self.deletionClient = deletionClient
    }

    public var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    /// Loads the private key or creates it, then ensures its peer public key is
    /// available. Returns false when any required step fails.
    @discardableResult
    public func loadOrCreate() -> Bool {
        guard isAvailable else { return false }
        guard loadPrivateKey() != nil || createPrivateKey() != nil else {
            return false
        }
        return ensurePeerPublic()
    }

    /// Derives 32 bytes with P-256 ECDH and the X9.63 SHA-256 KDF.
    public func sharedSecret() -> Data? {
        guard let privateKey = loadPrivateKey(),
              let peerPublic = loadPeerPublicKey() else { return nil }
        let parameters: [String: Any] = [
            SecKeyKeyExchangeParameter.requestedSize.rawValue as String: 32
        ]
        var error: Unmanaged<CFError>?
        guard let shared = SecKeyCopyKeyExchangeResult(
            privateKey,
            .ecdhKeyExchangeStandardX963SHA256,
            peerPublic,
            parameters as CFDictionary,
            &error
        ) as Data?, shared.count == 32 else { return nil }
        return shared
    }

    /// Removes the private key and its stored peer public key. Both independent
    /// deletes are attempted; `true` means each was deleted or already absent.
    public func delete() -> Bool {
        let privateResult = deletionClient.deletePrivateKey(
            applicationTag: configuration.applicationTag
        )
        let peerResult = deletionClient.deletePeerPublic(
            service: configuration.service,
            account: configuration.peerPublicAccount
        )
        return Self.deleteSucceeded(privateResult)
            && Self.deleteSucceeded(peerResult)
    }

    private func loadPrivateKey() -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: configuration.applicationTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let result,
              CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        return (result as! SecKey)
    }

    private func createPrivateKey() -> SecKey? {
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            &accessError
        ) else { return nil }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: configuration.applicationTag,
                kSecAttrAccessControl as String: access
            ]
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }

    private func ensurePeerPublic() -> Bool {
        if readPeerPublicData() != nil { return true }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256
        ]
        var error: Unmanaged<CFError>?
        guard let softwarePrivate = SecKeyCreateRandomKey(
            attributes as CFDictionary,
            &error
        ), let softwarePublic = SecKeyCopyPublicKey(softwarePrivate),
           let publicData = SecKeyCopyExternalRepresentation(
               softwarePublic,
               &error
           ) as Data? else { return false }
        return writePeerPublicData(publicData)
    }

    private func loadPeerPublicKey() -> SecKey? {
        guard let data = readPeerPublicData() else { return nil }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var error: Unmanaged<CFError>?
        return SecKeyCreateWithData(
            data as CFData,
            attributes as CFDictionary,
            &error
        )
    }

    private func readPeerPublicData() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: configuration.service,
            kSecAttrAccount as String: configuration.peerPublicAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else {
            return nil
        }
        return result as? Data
    }

    private func writePeerPublicData(_ data: Data) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: configuration.service,
            kSecAttrAccount as String: configuration.peerPublicAccount
        ]
        let update: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(
            query as CFDictionary,
            update as CFDictionary
        )
        if updateStatus == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        }
        return updateStatus == errSecSuccess
    }

    private static func deleteSucceeded(_ result: KeychainDeleteResult) -> Bool {
        switch result {
        case .deleted, .notFound:
            return true
        case .failed:
            return false
        }
    }
}
