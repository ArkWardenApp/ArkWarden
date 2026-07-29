import Foundation
import CryptoKit
import CommonCrypto

/// Pattern wrap construction.
/// v1: PBKDF2(pattern).
/// v2: HKDF(PBKDF2(pattern) + Secure Enclave ECDH).
enum WrapVersion {
    case v1, v2
}

/// Handles cryptographic operations for the main vault:
/// key derivation from pattern or recovery phrase, AES-256-GCM encrypt/decrypt,
/// master key wrapping in Keychain, and encrypted file I/O.
///
/// Architecture:
///   The main vault has a random 256-bit master key that encrypts all of its
///   data. That master key is wrapped (AES-GCM) by two separate credential keys:
///     1. pattern wrapping key, stored as "master.wrapped.pattern"
///        v1: PBKDF2(pattern)
///        v2: HKDF(PBKDF2(pattern) + Secure Enclave ECDH), device-bound
///     2. phrase-derived key, stored as "master.wrapped.phrase"
///        Always plain PBKDF2 (not SE-bound), for recovery and restore.
///   Unlocking with either credential unwraps the same master key.
///   Upgrading wrap version does not change the master key or re-encrypt files.
///   No master key is ever stored unwrapped.
///
///   Wing is an optional second vault with its own pattern and files.
///   Wing is not included in this repository. See https://arkwarden.app/wing/
final class VaultStore {

    nonisolated static let shared = VaultStore()
    nonisolated init() {}

    // MARK: - Keychain constants

    private let service               = "com.arkwarden.vault"
    private let hashAccount           = "pattern.hash"
    private let masterPatternAccount  = "master.wrapped.pattern"
    private let masterPhraseAccount   = "master.wrapped.phrase"
    private let pbkdf2SaltAccount     = "vault.pbkdf2.salt"
    private let wrapVersionAccount    = "vault.wrap.version"

    // MARK: - Credential key derivation

    private let pbkdf2Iterations: UInt32 = 600_000

    /// Derives a 256-bit key from a pattern using PBKDF2-HMAC-SHA256.
    func deriveKey(from pattern: [Int]) -> SymmetricKey {
        let password = Data(pattern.map(String.init).joined(separator: "-").utf8)
        return pbkdf2(password: password)
    }

    /// Derives a 256-bit wrapping key from a recovery phrase using PBKDF2-HMAC-SHA256.
    func deriveKey(fromPhrase words: [String]) -> SymmetricKey {
        let canonical = words.map { $0.lowercased().trimmingCharacters(in: .whitespaces) }.joined(separator: " ")
        let password = Data(canonical.utf8)
        return pbkdf2(password: password)
    }

    private func pbkdf2(password: Data) -> SymmetricKey {
        let salt = vaultSalt()
        var derived = Data(count: 32)
        derived.withUnsafeMutableBytes { derivedPtr in
            password.withUnsafeBytes { passwordPtr in
                salt.withUnsafeBytes { saltPtr in
                    let status = CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordPtr.baseAddress?.assumingMemoryBound(to: Int8.self),
                        password.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        pbkdf2Iterations,
                        derivedPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        32
                    )
                    precondition(status == kCCSuccess, "PBKDF2 derivation failed: \(status)")
                }
            }
        }
        return SymmetricKey(data: derived)
    }

    /// Returns the per-vault random salt, generating and storing it on first call.
    private func vaultSalt() -> Data {
        if let existing = keychainRead(account: pbkdf2SaltAccount) { return existing }
        var salt = Data(count: 32)
        salt.withUnsafeMutableBytes {
            _ = SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!)
        }
        keychainWrite(salt, account: pbkdf2SaltAccount)
        return salt
    }

    // MARK: - Wrap versioning (Secure Enclave)

    /// Persisted wrap version. Absent means v1.
    func currentWrapVersion() -> WrapVersion {
        keychainRead(account: wrapVersionAccount)?.first == 2 ? .v2 : .v1
    }

    private func writeWrapVersion(_ version: WrapVersion) {
        switch version {
        case .v2:
            keychainWrite(Data([2]), account: wrapVersionAccount)
        case .v1:
            keychainDelete(account: wrapVersionAccount)
        }
    }

    /// Pattern wrapping key for an explicit target version.
    /// v2 mixes PBKDF2(pattern) with the Secure Enclave ECDH secret via HKDF.
    /// Returns nil if target is v2 and the SE secret is unavailable.
    /// The HKDF info string is a fixed domain separator; do not change it.
    private func wrappingKey(forPattern pattern: [Int], target: WrapVersion) -> SymmetricKey? {
        candidateKey(patternKey: deriveKey(from: pattern), target: target)
    }

    /// Builds a wrapping key from an already-derived pattern key.
    private func candidateKey(patternKey: SymmetricKey, target: WrapVersion) -> SymmetricKey? {
        guard target == .v2 else { return patternKey }
        guard let shared = SecureEnclaveKey.sharedSecret() else { return nil }

        var ikm = patternKey.withUnsafeBytes { Data($0) }
        ikm.append(shared)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: vaultSalt(),
            info: Data("arkwarden.se.wrap.v1".utf8),
            outputByteCount: 32
        )
    }

    // MARK: - Master key management

    /// Returns true if a vault has been set up (master key exists).
    var hasStoredPattern: Bool {
        keychainRead(account: masterPatternAccount) != nil
    }

    /// Generates a new random master key, wraps it under the pattern key,
    /// and stores the wrapped key and pattern hash.
    /// Uses v2 when the Secure Enclave is available, otherwise v1.
    func setupVault(pattern: [Int]) {
        let masterKey = SymmetricKey(size: .bits256)

        writeWrapVersion(.v1)
        SecureEnclaveKey.delete()

        var target = WrapVersion.v1
        var wrapKey: SymmetricKey?
        if SecureEnclaveKey.isAvailable, SecureEnclaveKey.loadOrCreate() != nil {
            wrapKey = wrappingKey(forPattern: pattern, target: .v2)
            if wrapKey != nil { target = .v2 }
        }
        let key = wrapKey ?? wrappingKey(forPattern: pattern, target: .v1)!

        storeMasterKey(masterKey, wrappedWith: key, account: masterPatternAccount)
        storeHash(of: key, account: hashAccount)
        writeWrapVersion(target)
    }

    /// Re-wraps the master key under a new pattern. Verifies the current pattern first.
    /// Returns false if the current pattern is wrong or the master key can't be unwrapped.
    @discardableResult
    func changePattern(current: [Int], new: [Int]) -> Bool {
        guard verifyPattern(current) else { return false }
        guard let masterKey = masterKey(fromPattern: current) else { return false }
        guard let newKey = wrappingKey(forPattern: new, target: currentWrapVersion()) else {
            return false
        }
        storeMasterKey(masterKey, wrappedWith: newKey, account: masterPatternAccount)
        storeHash(of: newKey, account: hashAccount)
        return true
    }

    /// Migrates a legacy vault that used the pattern-derived key directly as the master key.
    /// Wraps the existing key under the new architecture without changing any encrypted data.
    func setupVault(pattern: [Int], existingKey: SymmetricKey) {
        let key = wrappingKey(forPattern: pattern, target: .v1)!
        storeMasterKey(existingKey, wrappedWith: key, account: masterPatternAccount)
        storeHash(of: key, account: hashAccount)
        writeWrapVersion(.v1)
    }

    /// Wraps the existing master key with a phrase-derived key and stores it.
    /// Call this after setupVault, once the user has their recovery phrase.
    /// Returns false if no master key is available to wrap.
    /// The phrase wrap is plain PBKDF2 and is not SE-bound.
    @discardableResult
    func storeRecoveryPhrase(_ words: [String], unlockedWith pattern: [Int]) -> Bool {
        guard let masterKey = masterKey(fromPattern: pattern) else { return false }
        let phraseKey = deriveKey(fromPhrase: words)
        storeMasterKey(masterKey, wrappedWith: phraseKey, account: masterPhraseAccount)
        return true
    }

    /// Unwraps and returns the master key using a pattern. Returns nil if pattern is wrong.
    func masterKey(fromPattern pattern: [Int]) -> SymmetricKey? {
        guard let wrapped = keychainRead(account: masterPatternAccount) else { return nil }
        let patternKey = deriveKey(from: pattern)
        let marker = currentWrapVersion()
        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        for version in order {
            guard let key = candidateKey(patternKey: patternKey, target: version),
                  let master = unwrapMasterKey(with: key, wrapped: wrapped) else { continue }
            if version != marker {
                writeWrapVersion(version)
            }
            return master
        }
        return nil
    }

    /// Unwraps and returns the master key using a recovery phrase. Returns nil if phrase is wrong.
    func masterKey(fromPhrase words: [String]) -> SymmetricKey? {
        let phraseKey = deriveKey(fromPhrase: words)
        return unwrapMasterKey(with: phraseKey, account: masterPhraseAccount)
    }

    // MARK: - Pattern hash (fast verification without full unwrap)

    /// Stores SHA-256 of the wrapping key (pattern key at v1, SE-mixed key at v2).
    private func storeHash(of wrappingKey: SymmetricKey, account: String) {
        let keyData = wrappingKey.withUnsafeBytes { Data($0) }
        keychainWrite(Data(SHA256.hash(data: keyData)), account: account)
    }

    /// Returns true when the pattern matches the stored hash.
    func verifyPattern(_ pattern: [Int]) -> Bool {
        guard let stored = keychainRead(account: hashAccount) else { return false }
        let patternKey = deriveKey(from: pattern)
        let marker = currentWrapVersion()
        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        for version in order {
            guard let key = candidateKey(patternKey: patternKey, target: version) else { continue }
            let keyData = key.withUnsafeBytes { Data($0) }
            if Data(SHA256.hash(data: keyData)) == stored { return true }
        }
        return false
    }

    func clearStoredPattern() {
        keychainDelete(account: hashAccount)
        keychainDelete(account: masterPatternAccount)
        keychainDelete(account: masterPhraseAccount)
        keychainDelete(account: pbkdf2SaltAccount)
        SecureEnclaveKey.delete()
        writeWrapVersion(.v1)
    }

    // MARK: - Master key wrap / unwrap

    private func storeMasterKey(_ masterKey: SymmetricKey, wrappedWith wrappingKey: SymmetricKey, account: String) {
        let masterData = masterKey.withUnsafeBytes { Data($0) }
        guard let wrapped = try? encrypt(masterData, key: wrappingKey) else { return }
        keychainWrite(wrapped, account: account)
    }

    private func unwrapMasterKey(with wrappingKey: SymmetricKey, account: String) -> SymmetricKey? {
        guard let wrapped = keychainRead(account: account) else { return nil }
        return unwrapMasterKey(with: wrappingKey, wrapped: wrapped)
    }

    private func unwrapMasterKey(with wrappingKey: SymmetricKey, wrapped: Data) -> SymmetricKey? {
        guard let masterData = try? decrypt(wrapped, key: wrappingKey) else { return nil }
        return SymmetricKey(data: masterData)
    }

    // MARK: - Encrypt / decrypt

    /// Encrypts data using AES-256-GCM. Returns nonce(12) + ciphertext + tag.
    nonisolated func encrypt(_ data: Data, key: SymmetricKey) throws -> Data {
        let sealed = try AES.GCM.seal(data, using: key)
        guard let combined = sealed.combined else {
            throw VaultError.encryptionFailed
        }
        return combined
    }

    /// Decrypts data produced by `encrypt(_:key:)`.
    nonisolated func decrypt(_ data: Data, key: SymmetricKey) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: data)
        return try AES.GCM.open(box, using: key)
    }

    // MARK: - File storage

    /// Root directory for encrypted vault files.
    nonisolated var vaultDirectory: URL {
        let base = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = base.appendingPathComponent("VaultFiles", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Encrypts `data` and writes it to disk. Returns the filename used.
    nonisolated func writeFile(id: UUID, data: Data, key: SymmetricKey) throws -> String {
        let encrypted = try encrypt(data, key: key)
        let filename = id.uuidString
        let url = vaultDirectory.appendingPathComponent(filename)
        try encrypted.write(to: url, options: .atomic)
        return filename
    }

    /// Reads and decrypts a file from disk.
    nonisolated func readFile(filename: String, key: SymmetricKey) throws -> Data {
        let url = vaultDirectory.appendingPathComponent(filename)
        let encrypted = try Data(contentsOf: url)
        return try decrypt(encrypted, key: key)
    }

    /// Deletes a file from disk.
    func deleteFile(filename: String) {
        let url = vaultDirectory.appendingPathComponent(filename)
        try? FileManager.default.removeItem(at: url)
    }

    /// Wipes main vault encrypted files, the index, and main vault Keychain entries.
    func deleteAllVaultData() {
        if let contents = try? FileManager.default.contentsOfDirectory(at: vaultDirectory, includingPropertiesForKeys: nil) {
            for url in contents { try? FileManager.default.removeItem(at: url) }
        }
        clearStoredPattern()
        for key in ["vault.name", "vault.icon", "vault.color"] {
            UserDefaults.standard.removeObject(forKey: key)
        }
    }

    // MARK: - Category index

    private nonisolated var indexURL: URL {
        vaultDirectory.appendingPathComponent("index")
    }

    /// Encrypts and saves the main vault's category index.
    nonisolated func saveIndex(_ categories: [CategoryModel], key: SymmetricKey) {
        writeIndex(categories, key: key, to: indexURL)
    }

    /// Loads and decrypts the main vault's category index.
    nonisolated func loadIndex(key: SymmetricKey) -> [CategoryModel] {
        readIndex(key: key, from: indexURL)
    }

    /// Encrypts a category index to disk using ChaCha20-Poly1305.
    private nonisolated func writeIndex(_ categories: [CategoryModel], key: SymmetricKey, to url: URL) {
        guard let json = try? JSONEncoder().encode(categories) else { return }
        guard let sealed = try? ChaChaPoly.seal(json, using: key) else { return }
        try? sealed.combined.write(to: url, options: .atomic)
    }

    /// Decrypts a category index from disk. Returns empty array if not found.
    private nonisolated func readIndex(key: SymmetricKey, from url: URL) -> [CategoryModel] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        if let box = try? ChaChaPoly.SealedBox(combined: data),
           let json = try? ChaChaPoly.open(box, using: key),
           let categories = try? JSONDecoder().decode([CategoryModel].self, from: json) {
            return categories
        }
        // Fallback for any index written with AES-GCM before this version
        guard let json = try? decrypt(data, key: key),
              let categories = try? JSONDecoder().decode([CategoryModel].self, from: json)
        else { return [] }
        return categories
    }

    // MARK: - Keychain helpers

    private func keychainRead(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String:  true,
            kSecMatchLimit as String:  kSecMatchLimitOne
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    private func keychainWrite(_ data: Data, account: String) {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let update: [String: Any] = [kSecValueData as String: data]
        if SecItemUpdate(query as CFDictionary, update as CFDictionary) == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            SecItemAdd(add as CFDictionary, nil)
        }
    }

    private func keychainDelete(account: String) {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - Errors

enum VaultError: Error {
    case encryptionFailed
    case decryptionFailed
    case fileNotFound
}
