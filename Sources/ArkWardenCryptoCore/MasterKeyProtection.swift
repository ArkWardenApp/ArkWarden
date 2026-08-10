import Foundation
import CryptoKit
import Security

public nonisolated enum WrapVersion: Equatable {
    case v1, v2
}

public nonisolated enum PatternBindingResult: Equatable {
    case success(WrapVersion)
    case failedRestored
    case failedUncertain
}

public nonisolated enum PatternVerification {
    case match, mismatch, unavailable
}

public nonisolated enum PatternChangeResult {
    case success, wrongPattern, unavailable, failed
}

public nonisolated enum VaultSaltError: Error {
    case generationFailed
    case persistenceFailed
    case missingFromExistingVault
    case unavailable
}

public struct PatternKeychainAccounts {
    public let wrap: String
    public let hash: String
    public let version: String
    public let stagedWrap: String
    public let stagedHash: String
    public let repairPending: String

    public init(
        wrap: String,
        hash: String,
        version: String,
        stagedWrap: String,
        stagedHash: String,
        repairPending: String
    ) {
        self.wrap = wrap
        self.hash = hash
        self.version = version
        self.stagedWrap = stagedWrap
        self.stagedHash = stagedHash
        self.repairPending = repairPending
    }
}

public struct MasterKeyProtectionConfiguration {
    public let service: String
    public let salt: String
    public let saltExistenceWrap: String
    public let recoveryWrap: String?
    public let pattern: PatternKeychainAccounts

    public init(
        service: String,
        salt: String,
        saltExistenceWrap: String,
        recoveryWrap: String?,
        pattern: PatternKeychainAccounts
    ) {
        self.service = service
        self.salt = salt
        self.saltExistenceWrap = saltExistenceWrap
        self.recoveryWrap = recoveryWrap
        self.pattern = pattern
    }
}

nonisolated enum KeychainReadResult {
    case found(Data)
    case notFound
    case failed(OSStatus)
}

nonisolated enum KeychainUpsertResult {
    case success
    case failed(OSStatus)
}

nonisolated enum KeychainDeleteResult {
    case deleted
    case notFound
    case failed(OSStatus)
}

nonisolated enum KeychainMutationResult: Equatable {
    case success
    case failedRestored
    case failedUncertain

    var succeeded: Bool {
        self == .success
    }
}

private nonisolated enum KeychainItemSnapshot {
    case found(Data)
    case notFound
}

private nonisolated enum WrapVersionReadResult {
    case found(WrapVersion)
    case failed
}

nonisolated protocol KeychainClient {
    func read(service: String, account: String) -> KeychainReadResult
    func upsert(
        _ data: Data,
        service: String,
        account: String
    ) -> KeychainUpsertResult
    func delete(service: String, account: String) -> KeychainDeleteResult
}

private nonisolated struct SecurityKeychainClient: KeychainClient {
    func read(service: String, account: String) -> KeychainReadResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { return .failed(status) }
            return .found(data)
        case errSecItemNotFound:
            return .notFound
        default:
            return .failed(status)
        }
    }

    func upsert(
        _ data: Data,
        service: String,
        account: String
    ) -> KeychainUpsertResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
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
            let addStatus = SecItemAdd(add as CFDictionary, nil)
            return addStatus == errSecSuccess ? .success : .failed(addStatus)
        }
        return updateStatus == errSecSuccess
            ? .success
            : .failed(updateStatus)
    }

    func delete(service: String, account: String) -> KeychainDeleteResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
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

@MainActor
public struct MasterKeyProtection {
    private let configuration: MasterKeyProtectionConfiguration
    private let secureEnclave: SecureEnclaveKey
    private let keychainClient: any KeychainClient

    public init(
        configuration: MasterKeyProtectionConfiguration,
        secureEnclave: SecureEnclaveKey
    ) {
        self.configuration = configuration
        self.secureEnclave = secureEnclave
        self.keychainClient = SecurityKeychainClient()
    }

    init(
        configuration: MasterKeyProtectionConfiguration,
        secureEnclave: SecureEnclaveKey,
        keychainClient: any KeychainClient
    ) {
        self.configuration = configuration
        self.secureEnclave = secureEnclave
        self.keychainClient = keychainClient
    }

    public static func generateMasterKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    public func vaultSalt() throws -> Data {
        switch keychainReadResult(account: configuration.salt) {
        case .found(let salt):
            return salt
        case .failed:
            throw VaultSaltError.unavailable
        case .notFound:
            break
        }

        switch keychainReadResult(account: configuration.saltExistenceWrap) {
        case .found:
            throw VaultSaltError.missingFromExistingVault
        case .failed:
            throw VaultSaltError.unavailable
        case .notFound:
            return try createVaultSalt()
        }
    }

    public func currentWrapVersion() -> WrapVersion {
        keychainRead(account: configuration.pattern.version)?.first == 2
            ? .v2
            : .v1
    }

    public func hasStoredPattern() -> Bool {
        keychainRead(account: configuration.pattern.wrap) != nil
    }

    public func hasRepairPending() -> Bool {
        keychainRead(account: configuration.pattern.repairPending) != nil
    }

    /// Creates a binding, preferring v2 only when the caller has already
    /// established that creation or use of device-bound material is allowed.
    /// A v2 derivation that is unavailable falls back to v1 before any write.
    /// Wrap, hash, and marker state are snapshotted before mutation. A failed
    /// write restores the exact previous found/absent state when possible and
    /// reports whether that compensation was complete. If the first wrap
    /// write fails, the snapshot is already unchanged, so no compensation is
    /// necessary and the result is `failedRestored`.
    public func bindPattern(
        _ pattern: [Int],
        masterKey: SymmetricKey,
        preferV2: Bool
    ) -> PatternBindingResult {
        let selected: (version: WrapVersion, key: SymmetricKey)
        do {
            selected = try bindingKey(pattern: pattern, preferV2: preferV2)
        } catch {
            return .failedRestored
        }

        guard let wrapSnapshot = snapshot(
            account: configuration.pattern.wrap
        ), let hashSnapshot = snapshot(
            account: configuration.pattern.hash
        ), let versionSnapshot = snapshot(
            account: configuration.pattern.version
        ) else { return .failedRestored }

        guard storeMasterKey(
            masterKey,
            wrappingKey: selected.key,
            account: configuration.pattern.wrap
        ) else { return .failedRestored }

        guard storeHash(selected.key, account: configuration.pattern.hash) else {
            return restore(
                wrapSnapshot,
                account: configuration.pattern.wrap
            ) ? .failedRestored : .failedUncertain
        }

        guard writeWrapVersion(selected.version) else {
            return restoreAll([
                (configuration.pattern.hash, hashSnapshot),
                (configuration.pattern.wrap, wrapSnapshot),
                (configuration.pattern.version, versionSnapshot)
            ]) ? .failedRestored : .failedUncertain
        }
        return .success(selected.version)
    }

    /// Replaces or creates a configured binding. The package obtains a typed
    /// snapshot immediately before mutation and never relies on caller state.
    public func updatePatternBinding(
        _ pattern: [Int],
        masterKey: SymmetricKey,
        preferV2ForFirstBinding: Bool
    ) -> Bool {
        updatePatternBindingResult(
            pattern,
            masterKey: masterKey,
            preferV2ForFirstBinding: preferV2ForFirstBinding
        ).succeeded
    }

    /// Compatibility wrapper for the pre-hardening API. `previousWrapped` was
    /// never safe to trust and is intentionally ignored; new callers must use
    /// the parameter-free overload above.
    @available(*, deprecated, message: "Use updatePatternBinding(_:masterKey:preferV2ForFirstBinding:); prior state is snapshotted internally")
    public func updatePatternBinding(
        _ pattern: [Int],
        masterKey: SymmetricKey,
        previousWrapped _: Data?,
        preferV2ForFirstBinding: Bool
    ) -> Bool {
        updatePatternBinding(
            pattern,
            masterKey: masterKey,
            preferV2ForFirstBinding: preferV2ForFirstBinding
        )
    }

    func updatePatternBindingResult(
        _ pattern: [Int],
        masterKey: SymmetricKey,
        preferV2ForFirstBinding: Bool
    ) -> KeychainMutationResult {
        guard let wrapSnapshot = snapshot(
            account: configuration.pattern.wrap
        ), let hashSnapshot = snapshot(
            account: configuration.pattern.hash
        ), let versionSnapshot = snapshot(
            account: configuration.pattern.version
        ) else { return .failedRestored }

        let selected: (version: WrapVersion, key: SymmetricKey)
        do {
            switch wrapSnapshot {
            case .notFound:
                selected = try bindingKey(
                    pattern: pattern,
                    preferV2: preferV2ForFirstBinding
                )
            case .found:
                guard case .found(let version) = currentWrapVersionResult() else {
                    return .failedRestored
                }
                guard let key = try wrappingKey(pattern: pattern, target: version) else {
                    return .failedRestored
                }
                selected = (version, key)
            }
        } catch {
            return .failedRestored
        }

        let pairResult = storeWrapAndHash(
            masterKey: masterKey,
            wrappingKey: selected.key,
            previousWrapped: wrapSnapshot
        )
        guard pairResult == .success else { return pairResult }
        guard writeWrapVersion(selected.version) else {
            return restoreAll([
                (configuration.pattern.hash, hashSnapshot),
                (configuration.pattern.wrap, wrapSnapshot),
                (configuration.pattern.version, versionSnapshot)
            ]) ? .failedRestored : .failedUncertain
        }
        return .success
    }

    /// Installs restored v1 material. Every value needed for compensation is
    /// snapshotted before mutation; a failed snapshot causes no restore write.
    public func restorePatternBinding(
        _ pattern: [Int],
        masterKey: SymmetricKey
    ) -> Bool {
        restorePatternBindingResult(pattern, masterKey: masterKey).succeeded
    }

    func restorePatternBindingResult(
        _ pattern: [Int],
        masterKey: SymmetricKey
    ) -> KeychainMutationResult {
        guard finishPendingPromotion() else { return .failedRestored }
        guard let key = try? wrappingKey(pattern: pattern, target: .v1) else {
            return .failedRestored
        }
        guard let wrapSnapshot = snapshot(
            account: configuration.pattern.wrap
        ), let hashSnapshot = snapshot(
            account: configuration.pattern.hash
        ), let versionSnapshot = snapshot(
            account: configuration.pattern.version
        ) else { return .failedRestored }

        guard storeMasterKey(
            masterKey,
            wrappingKey: key,
            account: configuration.pattern.wrap
        ) else { return .failedRestored }
        guard storeHash(key, account: configuration.pattern.hash) else {
            return restore(
                wrapSnapshot,
                account: configuration.pattern.wrap
            ) ? .failedRestored : .failedUncertain
        }
        guard writeWrapVersion(.v1) else {
            return restoreAll([
                (configuration.pattern.hash, hashSnapshot),
                (configuration.pattern.wrap, wrapSnapshot),
                (configuration.pattern.version, versionSnapshot)
            ]) ? .failedRestored : .failedUncertain
        }
        return .success
    }

    public func changePattern(
        current: [Int],
        new: [Int]
    ) -> PatternChangeResult {
        switch verifyPattern(current) {
        case .unavailable: return .unavailable
        case .mismatch: return .wrongPattern
        case .match: break
        }

        guard let masterKey = masterKey(fromPattern: current) else {
            return .wrongPattern
        }
        guard case .found(let version) = currentWrapVersionResult() else {
            return .unavailable
        }
        guard let newKey = try? wrappingKey(
            pattern: new,
            target: version
        ) else { return .unavailable }
        guard finishPendingPromotion() else { return .failed }
        guard let previousWrapped = snapshot(
            account: configuration.pattern.wrap
        ) else { return .unavailable }
        guard storeWrapAndHash(
            masterKey: masterKey,
            wrappingKey: newKey,
            previousWrapped: previousWrapped
        ).succeeded else { return .failed }
        return .success
    }

    public func verifyPattern(_ pattern: [Int]) -> PatternVerification {
        if hasRepairPending() { return .unavailable }
        guard let stored = storedPatternHash() else { return .mismatch }
        guard let patternKey = try? KeyDerivation.pattern(
            pattern,
            salt: vaultSalt()
        ) else { return .unavailable }

        let marker = currentWrapVersion()
        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        var markerCandidateDerivable = false
        for version in order {
            guard let key = try? candidateKey(
                patternKey: patternKey,
                target: version
            ) else { continue }
            if version == marker { markerCandidateDerivable = true }
            let keyData = key.withUnsafeBytes { Data($0) }
            if Data(SHA256.hash(data: keyData)) == stored { return .match }
        }
        return markerCandidateDerivable ? .mismatch : .unavailable
    }

    public func masterKey(fromPattern pattern: [Int]) -> SymmetricKey? {
        guard let wrapped = wrappedPatternData() else { return nil }
        guard let patternKey = try? KeyDerivation.pattern(
            pattern,
            salt: vaultSalt()
        ) else { return nil }

        let marker = currentWrapVersion()
        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        for version in order {
            guard let key = try? candidateKey(
                patternKey: patternKey,
                target: version
            ), let master = unwrapMasterKey(
                wrappingKey: key,
                wrapped: wrapped
            ) else { continue }
            if version != marker {
                if writeWrapVersion(version) {
                    _ = clearStagedBinding()
                }
            }
            return master
        }
        return nil
    }

    public func stageV2MigrationIfNeeded(
        pattern: [Int],
        masterKey: SymmetricKey
    ) {
        guard currentWrapVersion() == .v1 else {
            _ = finishPendingPromotion()
            return
        }
        guard let wrapKey = try? wrappingKey(pattern: pattern, target: .v2) else {
            return
        }

        let keyData = masterKey.withUnsafeBytes { Data($0) }
        guard let staged = try? FileEncryption.sealLegacy(keyData, key: wrapKey),
              let roundTrip = unwrapMasterKey(
                  wrappingKey: wrapKey,
                  wrapped: staged
              ), roundTrip.withUnsafeBytes({ Data($0) }) == keyData else { return }
        let hash = wrapKey.withUnsafeBytes { Data(SHA256.hash(data: Data($0))) }

        guard keychainWrite(staged, account: configuration.pattern.stagedWrap),
              keychainWrite(hash, account: configuration.pattern.stagedHash),
              keychainRead(account: configuration.pattern.stagedWrap) == staged,
              keychainRead(account: configuration.pattern.stagedHash) == hash else {
            return
        }
        guard writeWrapVersion(.v2) else { return }
        _ = finishPendingPromotion()
    }

    public func storeRecoveryPhrase(
        _ words: [String],
        masterKey: SymmetricKey
    ) -> Bool {
        guard let account = configuration.recoveryWrap,
              let phraseKey = try? KeyDerivation.recoveryPhrase(
                  words,
                  salt: vaultSalt()
              ) else { return false }
        return storeMasterKey(masterKey, wrappingKey: phraseKey, account: account)
    }

    public func masterKey(fromRecoveryPhrase words: [String]) -> SymmetricKey? {
        guard let account = configuration.recoveryWrap,
              let phraseKey = try? KeyDerivation.recoveryPhrase(
                  words,
                  salt: vaultSalt()
              ) else { return nil }
        return wrappedMasterKey(wrappingKey: phraseKey, account: account)
    }

    public func storeWrappedMasterKey(
        _ masterKey: SymmetricKey,
        wrappingKey: SymmetricKey,
        account: String
    ) -> Bool {
        storeMasterKey(masterKey, wrappingKey: wrappingKey, account: account)
    }

    public func wrappedMasterKey(
        wrappingKey: SymmetricKey,
        account: String
    ) -> SymmetricKey? {
        guard let wrapped = keychainRead(account: account) else { return nil }
        return unwrapMasterKey(wrappingKey: wrappingKey, wrapped: wrapped)
    }

    public func unwrapMasterKey(
        wrappingKey: SymmetricKey,
        wrapped: Data
    ) -> SymmetricKey? {
        guard let masterData = try? FileEncryption.openLegacy(
            wrapped,
            key: wrappingKey
        ) else { return nil }
        return SymmetricKey(data: masterData)
    }

    public func finishPendingPromotion() -> Bool {
        guard currentWrapVersion() == .v2 else { return true }
        switch keychainReadResult(account: configuration.pattern.stagedWrap) {
        case .found(let stagedWrap):
            guard keychainWrite(
                stagedWrap,
                account: configuration.pattern.wrap
            ) else { return false }
        case .notFound:
            break
        case .failed:
            return false
        }
        switch keychainReadResult(account: configuration.pattern.stagedHash) {
        case .found(let stagedHash):
            guard keychainWrite(
                stagedHash,
                account: configuration.pattern.hash
            ) else { return false }
        case .notFound:
            break
        case .failed:
            return false
        }
        return clearStagedBinding()
    }

    public func clearConfiguredPatternAccounts() -> Bool {
        deleteAll([
            configuration.pattern.hash,
            configuration.pattern.wrap,
            configuration.pattern.version,
            configuration.pattern.stagedWrap,
            configuration.pattern.stagedHash,
            configuration.pattern.repairPending
        ])
    }

    public func clearRecoveryMaterial() -> Bool {
        guard let account = configuration.recoveryWrap else { return true }
        return deleteSucceeded(keychainDelete(account: account))
    }

    public func clearSalt() -> Bool {
        deleteSucceeded(keychainDelete(account: configuration.salt))
    }

    public func clearStagedBinding() -> Bool {
        let wrapResult = keychainDelete(
            account: configuration.pattern.stagedWrap
        )
        let hashResult = keychainDelete(
            account: configuration.pattern.stagedHash
        )
        return deleteSucceeded(wrapResult) && deleteSucceeded(hashResult)
    }

    public func clearRepairPending() -> Bool {
        deleteSucceeded(keychainDelete(
            account: configuration.pattern.repairPending
        ))
    }

    public func clearWrappedMasterKey(account: String) -> Bool {
        deleteSucceeded(keychainDelete(account: account))
    }

    private func createVaultSalt() throws -> Data {
        var salt = Data(count: 32)
        let generated = salt.withUnsafeMutableBytes { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, 32, base)
        }
        guard generated == errSecSuccess else {
            throw VaultSaltError.generationFailed
        }
        guard keychainWrite(salt, account: configuration.salt) else {
            throw VaultSaltError.persistenceFailed
        }
        guard case .found(let stored) = keychainReadResult(
            account: configuration.salt
        ), stored == salt else {
            throw VaultSaltError.persistenceFailed
        }
        return salt
    }

    private func bindingKey(
        pattern: [Int],
        preferV2: Bool
    ) throws -> (version: WrapVersion, key: SymmetricKey) {
        if preferV2,
           let key = try wrappingKey(pattern: pattern, target: .v2) {
            return (.v2, key)
        }
        return (.v1, try wrappingKey(pattern: pattern, target: .v1)!)
    }

    private func wrappingKey(
        pattern: [Int],
        target: WrapVersion
    ) throws -> SymmetricKey? {
        try candidateKey(
            patternKey: KeyDerivation.pattern(pattern, salt: vaultSalt()),
            target: target
        )
    }

    private func candidateKey(
        patternKey: SymmetricKey,
        target: WrapVersion
    ) throws -> SymmetricKey? {
        guard target == .v2 else { return patternKey }
        guard let shared = secureEnclave.sharedSecret() else { return nil }
        var input = patternKey.withUnsafeBytes { Data($0) }
        input.append(shared)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: input),
            salt: try vaultSalt(),
            info: Data("arkwarden.se.wrap.v1".utf8),
            outputByteCount: 32
        )
    }

    private func wrappedPatternData() -> Data? {
        if currentWrapVersion() == .v2,
           let staged = keychainRead(account: configuration.pattern.stagedWrap) {
            return staged
        }
        return keychainRead(account: configuration.pattern.wrap)
    }

    private func storedPatternHash() -> Data? {
        if currentWrapVersion() == .v2,
           let staged = keychainRead(account: configuration.pattern.stagedHash) {
            return staged
        }
        return keychainRead(account: configuration.pattern.hash)
    }

    @discardableResult
    private func writeWrapVersion(_ version: WrapVersion) -> Bool {
        switch version {
        case .v2:
            return keychainWrite(
                Data([2]),
                account: configuration.pattern.version
            )
        case .v1:
            return deleteSucceeded(keychainDelete(
                account: configuration.pattern.version
            ))
        }
    }

    private func storeHash(_ wrappingKey: SymmetricKey, account: String) -> Bool {
        let keyData = wrappingKey.withUnsafeBytes { Data($0) }
        return keychainWrite(
            Data(SHA256.hash(data: keyData)),
            account: account
        )
    }

    private func storeWrapAndHash(
        masterKey: SymmetricKey,
        wrappingKey: SymmetricKey,
        previousWrapped: KeychainItemSnapshot
    ) -> KeychainMutationResult {
        guard storeMasterKey(
            masterKey,
            wrappingKey: wrappingKey,
            account: configuration.pattern.wrap
        ) else { return .failedRestored }
        guard storeHash(wrappingKey, account: configuration.pattern.hash) else {
            return restore(
                previousWrapped,
                account: configuration.pattern.wrap
            ) ? .failedRestored : .failedUncertain
        }
        return .success
    }

    private func storeMasterKey(
        _ masterKey: SymmetricKey,
        wrappingKey: SymmetricKey,
        account: String
    ) -> Bool {
        let masterData = masterKey.withUnsafeBytes { Data($0) }
        guard let wrapped = try? FileEncryption.sealLegacy(
            masterData,
            key: wrappingKey
        ) else { return false }
        return keychainWrite(wrapped, account: account)
    }

    private func keychainReadResult(account: String) -> KeychainReadResult {
        keychainClient.read(service: configuration.service, account: account)
    }

    private func keychainRead(account: String) -> Data? {
        if case .found(let data) = keychainReadResult(account: account) {
            return data
        }
        return nil
    }

    private func currentWrapVersionResult() -> WrapVersionReadResult {
        switch keychainReadResult(account: configuration.pattern.version) {
        case .found(let data):
            return .found(data.first == 2 ? .v2 : .v1)
        case .notFound:
            return .found(.v1)
        case .failed:
            return .failed
        }
    }

    private func snapshot(account: String) -> KeychainItemSnapshot? {
        switch keychainReadResult(account: account) {
        case .found(let data):
            return .found(data)
        case .notFound:
            return .notFound
        case .failed:
            return nil
        }
    }

    private func restore(
        _ snapshot: KeychainItemSnapshot,
        account: String
    ) -> Bool {
        switch snapshot {
        case .found(let data):
            return keychainWrite(data, account: account)
        case .notFound:
            return deleteSucceeded(keychainDelete(account: account))
        }
    }

    private func restoreAll(
        _ snapshots: [(account: String, snapshot: KeychainItemSnapshot)]
    ) -> Bool {
        var complete = true
        for item in snapshots {
            if !restore(item.snapshot, account: item.account) {
                complete = false
            }
        }
        return complete
    }

    private func deleteAll(_ accounts: [String]) -> Bool {
        var complete = true
        for account in accounts {
            if !deleteSucceeded(keychainDelete(account: account)) {
                complete = false
            }
        }
        return complete
    }

    private func deleteSucceeded(_ result: KeychainDeleteResult) -> Bool {
        switch result {
        case .deleted, .notFound:
            return true
        case .failed:
            return false
        }
    }

    @discardableResult
    private func keychainWrite(_ data: Data, account: String) -> Bool {
        switch keychainClient.upsert(
            data,
            service: configuration.service,
            account: account
        ) {
        case .success:
            return true
        case .failed:
            return false
        }
    }

    @discardableResult
    private func keychainDelete(account: String) -> KeychainDeleteResult {
        keychainClient.delete(
            service: configuration.service,
            account: account
        )
    }
}
