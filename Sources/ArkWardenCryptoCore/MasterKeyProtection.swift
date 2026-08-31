import Foundation
import CryptoKit
import Security

public nonisolated enum WrapVersion: Equatable {
    case v1, v2
}

/// Typed version-marker read. Missing marker is `.found(.v1)`. A failed
/// Keychain read is `.failed`, not a v1 vault.
public nonisolated enum WrapVersionReadResult: Equatable {
    case found(WrapVersion)
    case failed
}

/// Presence of a Keychain item without collapsing a failed read.
public nonisolated enum KeychainPresence: Equatable {
    case present
    case absent
    case unavailable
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

public nonisolated enum WrapMigrationOutcome: Equatable {
    case notNeeded
    case staged
    case failed
    case unavailable
}

public struct PatternKeychainAccounts {
    public let wrap: String
    public let hash: String
    public let version: String
    public let stagedWrap: String
    public let stagedHash: String
    public let repairPending: String
    public let outcome: String

    public init(
        wrap: String,
        hash: String,
        version: String,
        stagedWrap: String,
        stagedHash: String,
        repairPending: String,
        outcome: String
    ) {
        self.wrap = wrap
        self.hash = hash
        self.version = version
        self.stagedWrap = stagedWrap
        self.stagedHash = stagedHash
        self.repairPending = repairPending
        self.outcome = outcome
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

nonisolated protocol KeychainClient {
    func read(service: String, account: String) -> KeychainReadResult
    func upsert(
        _ data: Data,
        service: String,
        account: String
    ) -> KeychainUpsertResult
    func delete(service: String, account: String) -> KeychainDeleteResult
}

nonisolated struct SecurityKeychainClient: KeychainClient {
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
        return Self.readResult(status: status, result: result)
    }

    static func readResult(
        status: OSStatus,
        result: AnyObject?
    ) -> KeychainReadResult {
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                return .failed(errSecDecode)
            }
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
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        // A failed class-carrying update is a failed write. Do not retry
        // value-only: that would report success while leaving a weaker class.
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

    /// Display helper. Collapses a missing marker, a non-`2` byte, and a
    /// failed Keychain read to `.v1`. Authorize, unlock, and mutation paths
    /// must use `currentWrapVersionResult()` and treat `.failed` as
    /// unavailable.
    public func currentWrapVersion() -> WrapVersion {
        if case .found(let version) = currentWrapVersionResult() {
            return version
        }
        return .v1
    }

    public func currentWrapVersionResult() -> WrapVersionReadResult {
        switch keychainReadResult(account: configuration.pattern.version) {
        case .found(let data):
            return .found(data.first == 2 ? .v2 : .v1)
        case .notFound:
            return .found(.v1)
        case .failed:
            return .failed
        }
    }

    /// Display helper. A failed wrap read is treated as absent.
    public func hasStoredPattern() -> Bool {
        storedPatternPresence() == .present
    }

    public func storedPatternPresence() -> KeychainPresence {
        presence(keychainReadResult(account: configuration.pattern.wrap))
    }

    /// Display helper. A failed Keychain read is treated as "not pending."
    /// Authorize and unlock paths must use `repairPendingPresence()` and
    /// treat `.unavailable` as unavailable.
    public func hasRepairPending() -> Bool {
        repairPendingPresence() == .present
    }

    public func repairPendingPresence() -> KeychainPresence {
        presence(keychainReadResult(account: configuration.pattern.repairPending))
    }

    /// Ignored unless wrap bytes for this same vault generation are present,
    /// so an outcome from a previous vault cannot be read as current state.
    public func wrapMigrationOutcome() -> WrapMigrationOutcome? {
        switch keychainReadResult(account: configuration.pattern.wrap) {
        case .notFound, .failed:
            return nil
        case .found:
            break
        }
        switch keychainReadResult(account: configuration.pattern.outcome) {
        case .found(let data):
            return decodeMigrationOutcome(data)
        case .notFound, .failed:
            return nil
        }
    }

    @discardableResult
    public func recordMigrationOutcome(
        _ outcome: WrapMigrationOutcome
    ) -> Bool {
        keychainWrite(
            Data([encodeMigrationOutcome(outcome)]),
            account: configuration.pattern.outcome
        )
    }

    /// Creates a binding. When `preferV2` is true, v2 must succeed or nothing
    /// is written. `preferV2: false` binds at the legacy version for
    /// compatibility paths. Wrap and marker are snapshotted first. New binds
    /// do not write a wrapping-key hash. Unused hash accounts are deleted
    /// after a durable v2 wrap.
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
        ), let versionSnapshot = snapshot(
            account: configuration.pattern.version
        ) else { return .failedRestored }

        guard storeMasterKey(
            masterKey,
            wrappingKey: selected.key,
            account: configuration.pattern.wrap
        ) else { return .failedRestored }

        guard writeWrapVersion(selected.version) else {
            return restoreAll([
                (configuration.pattern.wrap, wrapSnapshot),
                (configuration.pattern.version, versionSnapshot)
            ]) ? .failedRestored : .failedUncertain
        }
        if selected.version == .v2 {
            _ = recordMigrationOutcome(.notNeeded)
            // Delete failure is retried by finishPendingPromotion on unlock.
            _ = discardLeftoverHashAccounts()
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

    /// Ignores `previousWrapped`. Use the overload without that parameter.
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

        guard storeMasterKey(
            masterKey,
            wrappingKey: selected.key,
            account: configuration.pattern.wrap
        ) else { return .failedRestored }
        guard writeWrapVersion(selected.version) else {
            return restoreAll([
                (configuration.pattern.wrap, wrapSnapshot),
                (configuration.pattern.version, versionSnapshot)
            ]) ? .failedRestored : .failedUncertain
        }
        if selected.version == .v2 {
            _ = recordMigrationOutcome(.notNeeded)
            // Delete failure is retried by finishPendingPromotion on unlock.
            _ = discardLeftoverHashAccounts()
        }
        return .success
    }

    /// Installs restored v2 material. If v2 cannot be derived, this writes
    /// nothing.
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
        switch bindPattern(pattern, masterKey: masterKey, preferV2: true) {
        case .success(.v2):
            return .success
        case .success(.v1):
            // Unreachable: `preferV2: true` either writes v2 or fails
            // without a wrap.
            return .failedRestored
        case .failedRestored:
            return .failedRestored
        case .failedUncertain:
            return .failedUncertain
        }
    }

    /// In-memory v2 wrap round-trip using `salt`, not the Keychain salt.
    /// Writes nothing. Restore uses this before wipe so a failure leaves the
    /// live wrap untouched.
    public func canSealV2(
        pattern: [Int],
        masterKey: SymmetricKey,
        salt: Data
    ) -> Bool {
        guard let wrapKey = try? wrappingKey(
            pattern: pattern,
            salt: salt,
            target: .v2
        ) else { return false }
        let masterData = masterKey.withUnsafeBytes { Data($0) }
        guard let wrapped = try? FileEncryption.sealUnauthenticatedBox(
            masterData,
            key: wrapKey
        ), let roundTrip = unwrapMasterKey(
            wrappingKey: wrapKey,
            wrapped: wrapped
        ) else { return false }
        return roundTrip.withUnsafeBytes { Data($0) } == masterData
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
            return .unavailable
        }
        guard case .found(let marker) = currentWrapVersionResult() else {
            return .unavailable
        }
        // Always wrap the new pattern at v2. A v1 marker upgrades when v2 can
        // be produced; otherwise leave the old wrap unchanged.
        guard let newKey = try? wrappingKey(pattern: new, target: .v2) else {
            return .unavailable
        }
        let masterData = masterKey.withUnsafeBytes { Data($0) }
        guard let sealed = try? FileEncryption.sealUnauthenticatedBox(
            masterData,
            key: newKey
        ), let roundTrip = unwrapMasterKey(
            wrappingKey: newKey,
            wrapped: sealed
        ), roundTrip.withUnsafeBytes({ Data($0) }) == masterData else {
            return .unavailable
        }

        switch marker {
        case .v2:
            guard finishPendingPromotion() else { return .failed }
        case .v1:
            // Staged wrap is ignored while the marker is v1. Delete it before
            // stamping v2 so a leftover staged account cannot shadow the new wrap.
            guard clearStagedBinding() else { return .failed }
        }

        guard let wrapSnapshot = snapshot(
            account: configuration.pattern.wrap
        ), let versionSnapshot = snapshot(
            account: configuration.pattern.version
        ) else { return .failed }

        guard keychainWrite(
            sealed,
            account: configuration.pattern.wrap
        ) else { return .failed }
        if marker == .v1 {
            guard writeWrapVersion(.v2) else {
                _ = restoreAll([
                    (configuration.pattern.wrap, wrapSnapshot),
                    (configuration.pattern.version, versionSnapshot)
                ])
                return .failed
            }
        }
        _ = recordMigrationOutcome(.notNeeded)
        // Delete failure is retried by finishPendingPromotion on unlock.
        _ = discardLeftoverHashAccounts()
        return .success
    }

    public func verifyPattern(_ pattern: [Int]) -> PatternVerification {
        switch keychainReadResult(account: configuration.pattern.repairPending) {
        case .found, .failed:
            return .unavailable
        case .notFound:
            break
        }
        guard case .found(let marker) = currentWrapVersionResult() else {
            return .unavailable
        }
        let wrapped: Data
        switch wrappedPatternData(marker: marker) {
        case .failed:
            return .unavailable
        case .notFound:
            return .mismatch
        case .found(let data):
            wrapped = data
        }
        let salt: Data
        do {
            salt = try vaultSalt()
        } catch {
            return .unavailable
        }
        // Empty credentials and CommonCrypto failure map here on purpose.
        guard let patternKey = try? KeyDerivation.pattern(
            pattern,
            salt: salt
        ) else { return .unavailable }

        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        var markerCandidateDerivable = false
        for version in order {
            guard let key = try? candidateKey(
                patternKey: patternKey,
                salt: salt,
                target: version
            ) else { continue }
            if version == marker { markerCandidateDerivable = true }
            if unwrapMasterKey(wrappingKey: key, wrapped: wrapped) != nil {
                return .match
            }
        }
        return markerCandidateDerivable ? .mismatch : .unavailable
    }

    public func masterKey(fromPattern pattern: [Int]) -> SymmetricKey? {
        switch keychainReadResult(account: configuration.pattern.repairPending) {
        case .found, .failed:
            return nil
        case .notFound:
            break
        }
        guard case .found(let marker) = currentWrapVersionResult() else {
            return nil
        }
        let wrapped: Data
        switch wrappedPatternData(marker: marker) {
        case .failed, .notFound:
            return nil
        case .found(let data):
            wrapped = data
        }
        // Empty credentials and CommonCrypto failure map here on purpose.
        guard let patternKey = try? KeyDerivation.pattern(
            pattern,
            salt: vaultSalt()
        ) else { return nil }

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
                    if version == .v2 {
                        // Delete failure is retried by finishPendingPromotion.
                        _ = discardLeftoverHashAccounts()
                    }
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
        switch currentWrapVersionResult() {
        case .failed:
            return
        case .found(.v2):
            if !finishPendingPromotion() {
                _ = recordMigrationOutcome(.staged)
            }
            return
        case .found(.v1):
            break
        }
        guard let wrapKey = try? wrappingKey(pattern: pattern, target: .v2) else {
            _ = recordMigrationOutcome(.unavailable)
            return
        }

        let keyData = masterKey.withUnsafeBytes { Data($0) }
        guard let staged = try? FileEncryption.sealUnauthenticatedBox(keyData, key: wrapKey),
              let roundTrip = unwrapMasterKey(
                  wrappingKey: wrapKey,
                  wrapped: staged
              ), roundTrip.withUnsafeBytes({ Data($0) }) == keyData else {
            _ = recordMigrationOutcome(.failed)
            return
        }

        guard keychainWrite(staged, account: configuration.pattern.stagedWrap),
              keychainRead(account: configuration.pattern.stagedWrap) == staged else {
            _ = recordMigrationOutcome(.failed)
            return
        }
        guard writeWrapVersion(.v2) else {
            _ = recordMigrationOutcome(.failed)
            return
        }
        _ = recordMigrationOutcome(.staged)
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

    /// Unwraps a stored master key. Returns nil unless the opened plaintext
    /// is exactly 32 bytes.
    public func unwrapMasterKey(
        wrappingKey: SymmetricKey,
        wrapped: Data
    ) -> SymmetricKey? {
        guard let masterData = try? FileEncryption.openUnauthenticatedBox(
            wrapped,
            key: wrappingKey
        ), masterData.count == 32 else { return nil }
        return SymmetricKey(data: masterData)
    }

    public func finishPendingPromotion() -> Bool {
        switch currentWrapVersionResult() {
        case .failed:
            return false
        case .found(.v1):
            return true
        case .found(.v2):
            break
        }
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
        // Never promote a staged wrapping-key hash. Hash accounts are removed
        // once a durable v2 wrap exists.
        guard discardLeftoverHashAccounts() else { return false }
        guard clearStagedBinding() else { return false }
        _ = recordMigrationOutcome(.notNeeded)
        return true
    }

    public func clearConfiguredPatternAccounts() -> Bool {
        deleteAll([
            configuration.pattern.hash,
            configuration.pattern.wrap,
            configuration.pattern.version,
            configuration.pattern.outcome,
            configuration.pattern.stagedWrap,
            configuration.pattern.stagedHash,
            configuration.pattern.repairPending
        ])
    }

    /// Removes wrapping-key hash accounts after a durable v2 wrap.
    /// `stagedHash` is the staged hash account. Not-found is success.
    @discardableResult
    private func discardLeftoverHashAccounts() -> Bool {
        deleteSucceeded(keychainDelete(account: configuration.pattern.hash))
            && deleteSucceeded(
                keychainDelete(account: configuration.pattern.stagedHash)
            )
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
        if preferV2 {
            guard let key = try wrappingKey(pattern: pattern, target: .v2) else {
                throw VaultSaltError.unavailable
            }
            return (.v2, key)
        }
        guard let key = try wrappingKey(pattern: pattern, target: .v1) else {
            throw VaultSaltError.unavailable
        }
        return (.v1, key)
    }

    private func wrappingKey(
        pattern: [Int],
        target: WrapVersion
    ) throws -> SymmetricKey? {
        try wrappingKey(pattern: pattern, salt: vaultSalt(), target: target)
    }

    private func wrappingKey(
        pattern: [Int],
        salt: Data,
        target: WrapVersion
    ) throws -> SymmetricKey? {
        try candidateKey(
            patternKey: try KeyDerivation.pattern(pattern, salt: salt),
            salt: salt,
            target: target
        )
    }

    private func candidateKey(
        patternKey: SymmetricKey,
        target: WrapVersion
    ) throws -> SymmetricKey? {
        try candidateKey(patternKey: patternKey, salt: vaultSalt(), target: target)
    }

    private func candidateKey(
        patternKey: SymmetricKey,
        salt: Data,
        target: WrapVersion
    ) throws -> SymmetricKey? {
        guard target == .v2 else { return patternKey }
        guard let shared = secureEnclave.sharedSecret() else { return nil }
        var input = patternKey.withUnsafeBytes { Data($0) }
        input.append(shared)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: input),
            salt: salt,
            info: Data("arkwarden.se.wrap.v1".utf8),
            outputByteCount: 32
        )
    }

    private func wrappedPatternData(marker: WrapVersion) -> KeychainReadResult {
        if marker == .v2 {
            switch keychainReadResult(account: configuration.pattern.stagedWrap) {
            case .found(let staged):
                return .found(staged)
            case .failed(let status):
                return .failed(status)
            case .notFound:
                break
            }
        }
        return keychainReadResult(account: configuration.pattern.wrap)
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

    private func encodeMigrationOutcome(_ outcome: WrapMigrationOutcome) -> UInt8 {
        switch outcome {
        case .notNeeded: return 0
        case .staged: return 1
        case .failed: return 2
        case .unavailable: return 3
        }
    }

    private func decodeMigrationOutcome(_ data: Data) -> WrapMigrationOutcome? {
        switch data.first {
        case 0: return .notNeeded
        case 1: return .staged
        case 2: return .failed
        case 3: return .unavailable
        default: return nil
        }
    }

    private func storeMasterKey(
        _ masterKey: SymmetricKey,
        wrappingKey: SymmetricKey,
        account: String
    ) -> Bool {
        let masterData = masterKey.withUnsafeBytes { Data($0) }
        guard let wrapped = try? FileEncryption.sealUnauthenticatedBox(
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

    private func presence(_ result: KeychainReadResult) -> KeychainPresence {
        switch result {
        case .found:
            return .present
        case .notFound:
            return .absent
        case .failed:
            return .unavailable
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
