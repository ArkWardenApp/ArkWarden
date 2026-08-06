import Foundation
import CryptoKit
import CommonCrypto

/// Handles all cryptographic operations for the vault:
/// key derivation from pattern or recovery phrase, AES-256-GCM encrypt/decrypt,
/// master key wrapping in Keychain, and encrypted file I/O.
///
/// Architecture:
///   The main vault has a random 256-bit master key that encrypts all of its
///   data. That master key is wrapped (AES-GCM) by two separate credential keys:
///     1. pattern-derived key: stored as "master.wrapped.pattern"
///     2. phrase-derived key: stored as "master.wrapped.phrase"
///   Unlocking with either credential unwraps the same master key.
///
///   No master key is ever stored unwrapped.
///
///   ArkWarden also has an optional second vault ("Wing") with its own key and
///   its own copy of these paths. It is not part of this repository; see
///   https://arkwarden.app/wing/
/// Which construction wraps the master key under the pattern.
///   v1: PBKDF2(pattern) is the wrapping key directly.
///   v2: HKDF(PBKDF2(pattern) + Secure Enclave ECDH secret) is the wrapping key,
///       so every unwrap and every hash check needs the SE key on this device.
enum WrapVersion {
    case v1, v2
}

/// Result of a pattern hash check.
///   match:       the pattern is correct.
///   mismatch:    the pattern is wrong.
///   unavailable: the check could not run at all (v2 vault, SE key unusable).
///                Callers must route to recovery or repair; never count this as
///                a wrong attempt and never fall back to the v1 derivation.
enum PatternVerification {
    case match, mismatch, unavailable
}

/// Result of a pattern change.
enum PatternChangeResult {
    case success, wrongPattern, unavailable, failed
}

/// Outcome of loading a category index, keeping "empty" and "damaged" apart.
///
/// - `missing`: no index file. A new vault.
///   **Normal, never damage.**
/// - `ok`: loaded, either from the primary or healed from the spare.
/// - `damaged`: bytes exist and neither copy opens. The vault must not be shown
///   as empty, and nothing may overwrite the file.
enum IndexLoadResult {
    case missing
    case ok([CategoryModel])
    case damaged

    /// Categories for display-only callers. Empty for both `missing` and
    /// `damaged`, which is why anything that acts on the difference must switch
    /// on the case instead.
    var categories: [CategoryModel] {
        if case .ok(let categories) = self { return categories }
        return []
    }

    var isDamaged: Bool {
        if case .damaged = self { return true }
        return false
    }
}

/// Outcome of a Keychain read, keeping "absent" and "could not read" apart.
enum KeychainReadResult {
    case found(Data)
    /// `errSecItemNotFound`: the item is definitively not there.
    case notFound
    /// Any other status. Absence cannot be concluded from this.
    case failed(OSStatus)
}

/// Why the per-vault PBKDF2 salt could not be provided.
///
/// Every case must stop the operation. The salt is an input to every key
/// derivation, so continuing with a different one produces keys that cannot
/// unwrap anything already stored.
enum VaultSaltError: Error {
    /// Secure random generation failed.
    case generationFailed
    /// The new salt could not be persisted, or did not read back identically.
    case persistenceFailed
    /// A vault exists but its salt is gone. Creating a replacement would derive
    /// different keys and make the existing encrypted material inaccessible.
    case missingFromExistingVault
    /// A Keychain read failed, so whether a vault exists is unknown. Usually
    /// transient: the next unlock retries.
    case unavailable
}

final class VaultStore {

    nonisolated static let shared = VaultStore()
    nonisolated init() {}

    // MARK: - Keychain constants

    private let service               = "com.arkwarden.vault"
    private let hashAccount           = "pattern.hash"
    private let masterPatternAccount  = "master.wrapped.pattern"
    private let masterPhraseAccount   = "master.wrapped.phrase"
    private let pbkdf2SaltAccount     = "vault.pbkdf2.salt"

    // Secure Enclave wrap versioning.
    // Markers: absent or 1 = legacy v1 wrap, 2 = SE-wrapped. Each wrap
    // migrates independently; never infer one marker from another.
    // ".next" accounts stage a migration; the marker is the atomic switch.
    private let wrapVersionAccount        = "vault.wrap.version"
    private let masterPatternNextAccount  = "master.wrapped.pattern.next"
    private let hashNextAccount           = "pattern.hash.next"
    // Covers rekeyPattern's window: it
    // regenerates the SE state BEFORE it can write the new wrap, so a crash
    // or a failed Keychain write in between leaves the primary wrap bound to
    // the dead keypair while the SE reads healthy. Set before the SE state is
    // destroyed, cleared only after every write of the re-key has landed.
    private let patternRepairPendingAccount = "pattern.repair.pending"

    // MARK: - Credential key derivation

    private let pbkdf2Iterations: UInt32 = 600_000

    /// Derives a 256-bit wrapping key from a pattern using PBKDF2-HMAC-SHA256.
    /// Throws `VaultSaltError` when the per-vault salt cannot be provided.
    func deriveKey(from pattern: [Int]) throws -> SymmetricKey {
        let password = Data(pattern.map(String.init).joined(separator: "-").utf8)
        return try pbkdf2(password: password)
    }

    /// Derives a 256-bit wrapping key from a BIP-39 phrase using PBKDF2-HMAC-SHA256.
    /// Throws `VaultSaltError` when the per-vault salt cannot be provided.
    func deriveKey(fromPhrase words: [String]) throws -> SymmetricKey {
        let canonical = words.map { $0.lowercased().trimmingCharacters(in: .whitespaces) }.joined(separator: " ")
        let password = Data(canonical.utf8)
        return try pbkdf2(password: password)
    }

    func pbkdf2(password: Data) throws -> SymmetricKey {
        pbkdf2(password: password, salt: try vaultSalt())
    }

    /// PBKDF2 derivation with an explicit salt, for callers that supply the
    /// salt rather than reading the local one.
    func pbkdf2(password: Data, salt: Data) -> SymmetricKey {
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

    /// Returns the per-vault random salt, creating it only for a genuinely new
    /// vault. Throws rather than substituting a fresh salt: the salt is an input
    /// to every derivation, so a different one silently produces keys that
    /// cannot unwrap any material already stored.
    private func vaultSalt() throws -> Data {
        switch keychainReadResult(account: pbkdf2SaltAccount) {
        case .found(let salt):
            return salt
        case .failed:
            // The salt may well exist; we simply could not read it. Creating one
            // now would overwrite it.
            throw VaultSaltError.unavailable
        case .notFound:
            break
        }

        // No salt. Only a vault that does not exist yet may have one created,
        // so establish existence from the master wrap, and refuse unless that
        // read is conclusive.
        switch keychainReadResult(account: masterPatternAccount) {
        case .found:
            throw VaultSaltError.missingFromExistingVault
        case .failed:
            throw VaultSaltError.unavailable
        case .notFound:
            return try createVaultSalt()
        }
    }

    /// Generates and persists a new salt, verifying it by reading it back.
    /// Only called for a vault with no existing key material.
    private func createVaultSalt() throws -> Data {
        var salt = Data(count: 32)
        let generated = salt.withUnsafeMutableBytes { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, 32, base)
        }
        guard generated == errSecSuccess else { throw VaultSaltError.generationFailed }

        guard keychainWrite(salt, account: pbkdf2SaltAccount) else {
            throw VaultSaltError.persistenceFailed
        }
        // Read back: a write that reports success but does not persist would
        // otherwise produce a vault whose material cannot be re-derived.
        guard case .found(let stored) = keychainReadResult(account: pbkdf2SaltAccount),
              stored == salt else {
            throw VaultSaltError.persistenceFailed
        }
        return salt
    }

    // MARK: - Wrap versioning (Secure Enclave)

    /// What the vault currently is, per the persisted marker. Read paths use
    /// this; write paths that CREATE v2 material (fresh setup, migration,
    /// repair) must pass an explicit target instead, because the marker does
    /// not exist yet at that moment.
    func currentWrapVersion() -> WrapVersion {
        let account = wrapVersionAccount
        return keychainRead(account: account)?.first == 2 ? .v2 : .v1
    }

    /// Persists the marker. v1 is represented by an absent marker so that
    /// legacy vaults and downgraded repairs look identical to read paths.
    @discardableResult
    private func writeWrapVersion(_ version: WrapVersion) -> Bool {
        let account = wrapVersionAccount
        switch version {
        case .v2:
            return keychainWrite(Data([2]), account: account)
        case .v1:
            keychainDelete(account: account)
            return true
        }
    }

    /// Derives the key that wraps the master key, for an explicit target
    /// version. At v2 the pattern-derived key is mixed with the Secure Enclave
    /// ECDH secret through HKDF, so the result can only be reproduced on this
    /// physical device. Returns nil when the target is v2 and the SE secret is
    /// unavailable; callers must surface that as `.unavailable`, never fall
    /// back to the v1 key (a silent wrong key would look like a wrong pattern).
    ///
    /// The HKDF info string is a fixed domain-separation constant for THIS
    /// construction, unrelated to WrapVersion. Never change it: every derived
    /// wrapping key changes with it, and every migrated vault stops unlocking.
    /// Throwing and nil mean different things here and must stay separate: nil
    /// is "v2 requested, SE secret unavailable" and routes to repair, while a
    /// throw is a salt failure. Folding one into the other would let a Keychain
    /// hiccup trigger the Secure Enclave repair flow.
    private func wrappingKey(forPattern pattern: [Int], target: WrapVersion) throws -> SymmetricKey? {
        try candidateKey(patternKey: try deriveKey(from: pattern), target: target)
    }

    /// Builds a candidate wrapping key from an ALREADY-DERIVED pattern key.
    /// The version resolver depends on this split: both version candidates share
    /// one PBKDF2 run, so testing the second version costs one ECDH + HKDF +
    /// SHA-256 instead of another 600k iterations. A wrong draw must stay as
    /// fast as it is today.
    private func candidateKey(patternKey: SymmetricKey, target: WrapVersion) throws -> SymmetricKey? {
        guard target == .v2 else { return patternKey }
        guard let shared = SecureEnclaveKey.sharedSecret() else { return nil }

        var ikm = patternKey.withUnsafeBytes { Data($0) }   // 32 bytes
        ikm.append(shared)                                   // 32 bytes, fixed order
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: try vaultSalt(),
            info: Data("arkwarden.se.wrap.v1".utf8),
            outputByteCount: 32
        )
    }

    /// The wrapped-master blob to unwrap. While a migration's promotion is
    /// still pending (marker already v2, side account not yet promoted), the
    /// side account holds the live material and must win over the primary.
    private func wrappedPatternData() -> Data? {
        let primary = masterPatternAccount
        let next    = masterPatternNextAccount
        if currentWrapVersion() == .v2, let staged = keychainRead(account: next) {
            return staged
        }
        return keychainRead(account: primary)
    }

    /// The stored pattern hash, with the same staged-account preference.
    private func storedPatternHash() -> Data? {
        let primary = hashAccount
        let next    = hashNextAccount
        if currentWrapVersion() == .v2, let staged = keychainRead(account: next) {
            return staged
        }
        return keychainRead(account: primary)
    }

    /// Makes a pending migration's side accounts the primaries, then deletes
    /// them. Safe to retry at any time. Writers to the primary accounts MUST
    /// call this after their authenticated unwrap and before their write:
    /// promote, never delete, because deleting and then crashing before the
    /// primary write leaves a v2 marker pointing at a v1-only primary, which
    /// kills pattern unlock on a vault that was healthy a moment earlier.
    /// (Repair is the one exception and deletes instead; see rekey below.)
    /// Returns false when a Keychain copy failed; the side accounts are then
    /// left in place so no material is lost.
    @discardableResult
    private func promoteStagedWrapIfNeeded() -> Bool {
        guard currentWrapVersion() == .v2 else { return true }
        let wrapPrimary = masterPatternAccount
        let wrapNext    = masterPatternNextAccount
        let hashPrimary = hashAccount
        let hashNext    = hashNextAccount

        if let stagedWrap = keychainRead(account: wrapNext) {
            guard keychainWrite(stagedWrap, account: wrapPrimary) else { return false }
        }
        if let stagedHash = keychainRead(account: hashNext) {
            guard keychainWrite(stagedHash, account: hashPrimary) else { return false }
        }
        keychainDelete(account: wrapNext)
        keychainDelete(account: hashNext)
        return true
    }

    /// Deletes the staged side accounts without promoting them. Only for the
    /// repair path, where any staged material was produced by SE state that is
    /// now gone and promoting it would restore unopenable material.
    private func deleteStagedWrap() {
        keychainDelete(account: masterPatternNextAccount)
        keychainDelete(account: hashNextAccount)
    }

    // MARK: - Master key management

    /// Returns true if a vault has been set up (master key exists).
    var hasStoredPattern: Bool {
        keychainRead(account: masterPatternAccount) != nil
    }

    /// Generates a new random master key, wraps it with the pattern-derived key,
    /// and stores both the wrapped master key and a pattern hash for fast verification.
    /// Call this once during initial vault setup.
    ///
    /// New vaults land at v2 directly when the Secure Enclave is usable, with
    /// an EXPLICIT v2 target: the marker does not exist yet, so deriving the
    /// version from it would produce a v1 wrap and then stamp the vault v2,
    /// which bricks pattern unlock on the very next attempt. The marker is
    /// written last and must match the material actually produced.
    /// Returns false when any Keychain write fails; callers must not treat the
    /// vault as created.
    func setupVault(pattern: [Int]) -> Bool {
        do { return try setupVaultThrowing(pattern: pattern) }
        catch {
            // Salt unavailable: leave nothing half-written so setup can retry
            // cleanly.
            clearStoredPattern()
            return false
        }
    }

    private func setupVaultThrowing(pattern: [Int]) throws -> Bool {
        let masterKey = SymmetricKey(size: .bits256)

        // Keychain survives app deletion, so a reinstall must never inherit a
        // stale SE key, marker, half-migrated side accounts, or a pending
        // repair flag from a previous vault. A stale flag would make every
        // verify on the fresh vault read unavailable. Safe here: this runs
        // only at new-vault creation.
        writeWrapVersion(.v1)
        deleteStagedWrap()
        keychainDelete(account: patternRepairPendingAccount)
        SecureEnclaveKey.delete()

        var target = WrapVersion.v1
        var wrapKey: SymmetricKey?
        if SecureEnclaveKey.featureEnabled, SecureEnclaveKey.isAvailable,
           SecureEnclaveKey.loadOrCreate() != nil {
            wrapKey = try wrappingKey(forPattern: pattern, target: .v2)
            if wrapKey != nil { target = .v2 }
        }
        // v1 is plain PBKDF2, so it only fails if the salt does, which throws.
        let key = try wrapKey ?? wrappingKey(forPattern: pattern, target: .v1)!

        guard storeMasterKey(masterKey, wrappedWith: key, account: masterPatternAccount),
              storeHash(of: key, account: hashAccount),
              writeWrapVersion(target) else {
            // Partial Keychain state is worse than nothing: clear so setup can
            // retry cleanly rather than leave wrap/hash/marker out of sync.
            clearStoredPattern()
            return false
        }

        return true
    }

    /// Re-wraps the master key under a new pattern. Verifies the current pattern first.
    /// Never changes the wrap version: both sides derive at what the vault
    /// currently is. Order matters: the authenticated unwrap may legitimately
    /// read a pending side account, so the promotion happens after it and
    /// before the primary write (promote, never delete; see the promote doc).
    /// Wrap and hash are written as a pair: if the hash write fails after the
    /// wrap succeeded, the previous wrap is restored so verify and unwrap stay
    /// aligned with the pattern the user still knows.
    func changePattern(current: [Int], new: [Int]) -> PatternChangeResult {
        switch verifyPattern(current) {
        case .unavailable: return .unavailable
        case .mismatch:    return .wrongPattern
        case .match:       break
        }
        // Resolver unwrap, not a marker-version unwrap: the verify above may
        // have matched through the fallback (stale marker, e.g. reached via a
        // phrase unlock that never healed it), and a plain unwrap would then
        // fail against the same material verify just admitted. The resolver
        // also heals the marker, so the new wrap below derives at what the
        // vault truly is.
        guard let masterKey = resolvedMasterKey(pattern: current) else {
            return .wrongPattern
        }
        // `try?` collapses a salt failure into the same .unavailable routing
        // already used when the SE secret is missing: both mean "cannot derive
        // right now", and neither is a wrong pattern.
        guard let newKey = try? wrappingKey(forPattern: new, target: currentWrapVersion()) ?? nil else {
            return .unavailable
        }
        guard promoteStagedWrapIfNeeded() else { return .failed }
        // Snapshot after promote so rollback restores the live primary, not a
        // stale pre-promotion blob. The value remains optional so the rollback
        // contract can handle absence without introducing a separate failure
        // path.
        let previousWrapped = keychainRead(account: masterPatternAccount)
        guard storeWrapAndHash(
            masterKey: masterKey,
            wrappingKey: newKey,
            wrapAccount: masterPatternAccount,
            hashAccount: hashAccount,
            previousWrapped: previousWrapped
        ) else {
            return .failed
        }
        return .success
    }

    /// Migrates a legacy vault that used the pattern-derived key directly as the master key.
    /// Wraps the existing key under the new architecture without changing any encrypted data.
    /// Always lands at v1; the vault migrates to v2 at its next successful
    /// pattern unlock. Callers must never reach this on a v2 vault; the unlock
    /// path gates it.
    /// Returns false when wrap/hash/marker persistence fails, since the caller must
    /// throw rather than leave a vault with no pattern wrap.
    func setupVault(pattern: [Int], existingKey: SymmetricKey) -> Bool {
        promoteStagedWrapIfNeeded()
        guard let key = try? wrappingKey(forPattern: pattern, target: .v1) ?? nil else {
            return false
        }
        let previousWrapped = keychainRead(account: masterPatternAccount)
        guard storeMasterKey(existingKey, wrappedWith: key, account: masterPatternAccount) else { return false }
        guard storeHash(of: key, account: hashAccount) else {
            if let previousWrapped {
                _ = keychainWrite(previousWrapped, account: masterPatternAccount)
            }
            return false
        }
        guard writeWrapVersion(.v1) else { return false }
        // Fresh v1 material under a plain pattern key needs no repair; a
        // stale flag here would make every verify read unavailable.
        keychainDelete(account: patternRepairPendingAccount)
        return true
    }

    /// Wraps the existing master key with a phrase-derived key and stores it.
    /// Call this after setupVault, once the user has their recovery phrase.
    /// Returns false if no master key is available to wrap, or if persisting the
    /// wrapped key fails, callers MUST surface this rather than assume success,
    /// otherwise the user keeps a recovery phrase that can never unlock the vault.
    @discardableResult
    func storeRecoveryPhrase(_ words: [String], unlockedWith pattern: [Int]) -> Bool {
        // Version-aware unwrap on the pattern side only. The phrase wrap stays
        // plain: it must remain reproducible off-device.
        guard let masterKey = masterKey(fromPattern: pattern) else { return false }
        guard let phraseKey = try? deriveKey(fromPhrase: words) else { return false }
        return storeMasterKey(masterKey, wrappedWith: phraseKey, account: masterPhraseAccount)
    }

    /// Unwraps and returns the master key using a pattern. Returns nil if the
    /// pattern is wrong, or if no version's key can unwrap the material.
    /// Runs the version resolver, so a stale marker self-heals here.
    func masterKey(fromPattern pattern: [Int]) -> SymmetricKey? {
        resolvedMasterKey(pattern: pattern)
    }

    /// Version resolver, unwrap side: the self-heal lives here. The marker
    /// chooses which candidate to try first; the authenticated unwrap decides
    /// what is true. The unwrap is attempted even when the hash disagreed:
    /// AES-GCM authentication is definitive and a stale hash must not veto it.
    private func resolvedMasterKey(pattern: [Int]) -> SymmetricKey? {
        guard let wrapped = wrappedPatternData() else { return nil }
        guard let patternKey = try? deriveKey(from: pattern) else { return nil }
        let marker = currentWrapVersion()
        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        for version in order {
            guard let key = try? candidateKey(patternKey: patternKey, target: version),
                  let master = unwrapMasterKey(with: key, wrapped: wrapped) else { continue }
            if version != marker {
                // SELF-HEAL: the material proved the marker stale. Rewrite the
                // marker to what actually unwrapped and drop the side accounts.
                // NON-FATAL on failure: the unwrap already succeeded, so the
                // key is returned regardless; a stale marker just means the
                // resolver retries this same heal at the next draw. A
                // transient Keychain error must never fail a healable unlock.
                writeWrapVersion(version)
                deleteStagedWrap()
            }
            return master
        }
        // Neither version unwraps: never guess, never write. Callers route to
        // recovery (the unlock path treats this as unavailable after a hash match).
        return nil
    }

    /// Unwraps and returns the master key using a recovery phrase. Returns nil if phrase is wrong.
    func masterKey(fromPhrase words: [String]) -> SymmetricKey? {
        guard let phraseKey = try? deriveKey(fromPhrase: words) else { return nil }
        return unwrapMasterKey(with: phraseKey, account: masterPhraseAccount)
    }

    // MARK: - Pattern hash (fast verification without full unwrap)

    /// Stores SHA-256 of the WRAPPING key. At v1 that is the pattern-derived
    /// key, as before. At v2 it is the SE-mixed key, which is the point: a
    /// hash the SE does not participate in is an offline oracle for the
    /// pattern, and wrapping the master key alone would not close the offline
    /// attack. Do not "optimise" this back to hashing the pattern key.
    /// Not `@discardableResult`: a failed hash write desyncs verify from unwrap.
    private func storeHash(of wrappingKey: SymmetricKey, account: String) -> Bool {
        let keyData = wrappingKey.withUnsafeBytes { Data($0) }
        return keychainWrite(Data(SHA256.hash(data: keyData)), account: account)
    }

    /// Writes a new master-key wrap and its matching pattern hash. If the hash
    /// write fails after the wrap succeeded, restores `previousWrapped` so the
    /// vault stays unlockable with the pattern that still matches the hash.
    /// `previousWrapped` is nil when no wrap existed yet, a first-time bind.
    /// There is then nothing to roll back to, so a failed hash write removes
    /// the wrap this call just made rather than restoring an earlier one.
    private func storeWrapAndHash(
        masterKey: SymmetricKey,
        wrappingKey: SymmetricKey,
        wrapAccount: String,
        hashAccount: String,
        previousWrapped: Data?
    ) -> Bool {
        guard storeMasterKey(masterKey, wrappedWith: wrappingKey, account: wrapAccount) else {
            return false
        }
        guard storeHash(of: wrappingKey, account: hashAccount) else {
            if let previousWrapped {
                _ = keychainWrite(previousWrapped, account: wrapAccount)
            } else {
                keychainDelete(account: wrapAccount)
            }
            return false
        }
        return true
    }

    func verifyPattern(_ pattern: [Int]) -> PatternVerification {
        verify(pattern)
    }

    /// Version resolver, verify side. READ-ONLY, because this is called from non-auth
    /// contexts, so healing never happens here;
    /// it lives in the unwrap path that follows a successful gate.
    ///
    /// The marker chooses which candidate to try first; both candidates share
    /// one PBKDF2 run. The persisted marker and stored material can temporarily
    /// disagree during compatibility transitions, so both supported
    /// constructions are checked.
    private func verify(_ pattern: [Int]) -> PatternVerification {
        // A vault whose repair is pending has a hash bound to a dead SE
        // keypair. Comparing against it is meaningless: the correct pattern
        // would read as a mismatch and consume an unlock attempt. Surface
        // unavailable instead.
        if keychainRead(account: patternRepairPendingAccount) != nil {
            return .unavailable
        }
        guard let stored = storedPatternHash() else { return .mismatch }

        // A salt failure means the check cannot run at all, which is exactly
        // what .unavailable exists for: route to recovery without consuming an
        // attempt.
        guard let patternKey = try? deriveKey(from: pattern) else { return .unavailable }
        let marker = currentWrapVersion()
        let order: [WrapVersion] = marker == .v2 ? [.v2, .v1] : [.v1, .v2]
        var markerCandidateDerivable = false
        for version in order {
            guard let key = try? candidateKey(patternKey: patternKey, target: version) else { continue }
            if version == marker { markerCandidateDerivable = true }
            let keyData = key.withUnsafeBytes { Data($0) }
            if Data(SHA256.hash(data: keyData)) == stored { return .match }
        }
        // Marker's own candidate ran and nothing matched: a wrong pattern.
        // Marker says v2 with the SE dead and v1 not matching either: a wrong
        // pattern and a correct pattern against dead v2 material look the
        // same, and mismatch must never be guessed.
        return markerCandidateDerivable ? .mismatch : .unavailable
    }

    func clearStoredPattern() {
        keychainDelete(account: hashAccount)
        keychainDelete(account: masterPatternAccount)
        keychainDelete(account: masterPhraseAccount)
        keychainDelete(account: pbkdf2SaltAccount)
        // SE wrap state: the SE key, its peer public, the version marker, any
        // side accounts left behind by a crashed migration, and the pending
        // repair flag.
        SecureEnclaveKey.delete()
        writeWrapVersion(.v1)
        deleteStagedWrap()
        keychainDelete(account: patternRepairPendingAccount)
    }

    // MARK: - v1 -> v2 migration (Secure Enclave)

    /// Migrates the main pattern wrap to v2. Call only right after a
    /// SUCCESSFUL pattern unlock, with the pattern and the unwrapped master
    /// key in hand. Safe to call every unlock: it no-ops at v2 (after retrying
    /// a pending promotion) and aborts without writing on any failure, leaving
    /// the vault at v1 to retry at the next unlock.
    func migrateMainWrapIfNeeded(pattern: [Int], masterKey: SymmetricKey) {
        migrateWrapIfNeeded(pattern: pattern, key: masterKey)
    }

    /// The staged wrap migration. The primary
    /// account is never mutated while the marker still says v1: the new wrap
    /// goes to a side account, and the marker write is the single atomic
    /// switch. Readers prefer the side account while the marker is v2, so the
    /// final promotion is an optimisation that can be retried at any unlock.
    private func migrateWrapIfNeeded(pattern: [Int], key: SymmetricKey) {
        guard SecureEnclaveKey.featureEnabled else { return }
        guard currentWrapVersion() == .v1 else {
            // Already v2: finish a pending promotion / clean up an orphan.
            promoteStagedWrapIfNeeded()
            return
        }
        guard SecureEnclaveKey.isAvailable, SecureEnclaveKey.loadOrCreate() != nil else { return }

        // Explicit .v2: the marker still reads v1 at this moment. wrappingKey
        // returning non-nil at .v2 structurally guarantees the SE shared
        // secret participated; a plain round-trip alone could not tell a v1
        // key from a v2 one.
        // A salt failure aborts the migration silently: the vault stays v1 and
        // retries at the next unlock, exactly as when the SE is unavailable.
        guard let wrapKey = try? wrappingKey(forPattern: pattern, target: .v2) else { return }

        // Verify in memory before any Keychain write.
        let keyData = key.withUnsafeBytes { Data($0) }
        guard let staged = try? encrypt(keyData, key: wrapKey),
              let roundTrip = unwrapMasterKey(with: wrapKey, wrapped: staged),
              roundTrip.withUnsafeBytes({ Data($0) }) == keyData else { return }
        let hash = wrapKey.withUnsafeBytes { Data(SHA256.hash(data: Data($0))) }

        // Write the side accounts only; the primaries still hold valid v1
        // material. Then re-read to confirm the Keychain round-trip.
        let wrapNext = masterPatternNextAccount
        let hashNext = hashNextAccount
        guard keychainWrite(staged, account: wrapNext),
              keychainWrite(hash, account: hashNext),
              keychainRead(account: wrapNext) == staged,
              keychainRead(account: hashNext) == hash else { return }

        // The atomic switch. From here readers use the side accounts.
        guard writeWrapVersion(.v2) else { return }

        // Promotion; retried at later unlocks if it fails here.
        promoteStagedWrapIfNeeded()
    }

    // MARK: - Repair (v2 vault with an unusable SE key)

    /// True when pattern unlock cannot work on this device: the vault is
    /// marked v2 but the SE secret cannot be derived, or an interrupted
    /// re-key left the primary wrap bound to a regenerated (dead) keypair.
    /// Phrase unlock still works; offer the repair below after it succeeds.
    var patternRepairNeeded: Bool {
        if keychainRead(account: patternRepairPendingAccount) != nil { return true }
        return currentWrapVersion() == .v2 && SecureEnclaveKey.sharedSecret() == nil
    }

    /// Re-keys pattern unlock after a phrase unlock. This is
    /// a re-key, not a change: it never verifies a pattern. The side accounts
    /// are DELETED first (staged material from the dead SE state must never be
    /// promoted), the SE material is regenerated from scratch, and the target
    /// comes from whether the fresh derivation succeeded, degrading to v1
    /// rather than bricking. The marker is rewritten to match the material.
    @discardableResult
    func rekeyPattern(_ newPattern: [Int], masterKey: SymmetricKey) -> Bool {
        // On a salt failure the repair-pending flag stays set, so repair is
        // offered again rather than the vault appearing healthy.
        do { return try rekeyPatternThrowing(newPattern, masterKey: masterKey) }
        catch { return false }
    }

    private func rekeyPatternThrowing(_ newPattern: [Int], masterKey: SymmetricKey) throws -> Bool {
        // From the SE deletion below
        // until the last write at the bottom, a crash or write failure leaves
        // the primary wrap bound to a dead keypair while the SE reads
        // healthy. The flag keeps the broken state detectable so the repair
        // is offered again; it is cleared only when everything has landed.
        // The flags ARE the protection, so if they cannot be written the
        // repair aborts here, before anything has been destroyed.
        guard keychainWrite(Data([1]), account: patternRepairPendingAccount) else { return false }
        deleteStagedWrap()
        SecureEnclaveKey.delete()

        var target = WrapVersion.v1
        var wrapKey: SymmetricKey?
        if SecureEnclaveKey.featureEnabled, SecureEnclaveKey.isAvailable,
           SecureEnclaveKey.loadOrCreate() != nil {
            wrapKey = try wrappingKey(forPattern: newPattern, target: .v2)
            if wrapKey != nil { target = .v2 }
        }
        let key = try wrapKey ?? wrappingKey(forPattern: newPattern, target: .v1)!

        guard storeMasterKey(masterKey, wrappedWith: key, account: masterPatternAccount),
              storeHash(of: key, account: hashAccount),
              writeWrapVersion(target) else {
            // The flag stays set: the material is now partial (orphaned wrap,
            // stale hash, or wrong marker) and the next phrase unlock must
            // offer this repair again.
            return false
        }
        keychainDelete(account: patternRepairPendingAccount)
        return true
    }

    // MARK: - Master key wrap / unwrap

    /// Wraps `masterKey` under `wrappingKey` and persists it. Returns false if
    /// encryption or the Keychain write fails, so callers can fail loudly instead
    /// of silently leaving a vault without usable key material.
    /// Not `@discardableResult`: callers must decide what a failed write means.
    private func storeMasterKey(_ masterKey: SymmetricKey, wrappedWith wrappingKey: SymmetricKey, account: String) -> Bool {
        let masterData = masterKey.withUnsafeBytes { Data($0) }
        guard let wrapped = try? encrypt(masterData, key: wrappingKey) else { return false }
        return keychainWrite(wrapped, account: account)
    }

    private func unwrapMasterKey(with wrappingKey: SymmetricKey, account: String) -> SymmetricKey? {
        guard let wrapped = keychainRead(account: account) else { return nil }
        return unwrapMasterKey(with: wrappingKey, wrapped: wrapped)
    }

    /// Unwraps a master key from an explicit wrapped blob.
    func unwrapMasterKey(with wrappingKey: SymmetricKey, wrapped: Data) -> SymmetricKey? {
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

    /// Validates `filename` and resolves it to a URL inside the vault directory.
    ///
    /// Two independent checks. The UUID match is the real gate: every filename
    /// this store writes comes from `UUID().uuidString`. Containment is the
    /// backstop, so that a future change to what counts as a valid name cannot
    /// silently become a path-traversal hole.
    ///
    /// `appendingPathComponent` does not reject `..`, so without this a filename
    /// could resolve outside the vault directory entirely.
    ///
    /// The reserved index filenames are not UUIDs,
    /// so this rejects them too. That is intended: they have their own URL
    /// accessors and must never be reachable through a per-file call.
    private nonisolated func validatedFileURL(_ filename: String) throws -> URL {
        guard UUID(uuidString: filename) != nil else {
            throw VaultError.invalidFilename
        }
        let directory = vaultDirectory.standardizedFileURL
        let url = directory.appendingPathComponent(filename).standardizedFileURL
        // Compare the parent directory rather than a path prefix: a prefix test
        // would also accept a sibling directory whose name merely starts the
        // same way.
        guard url.deletingLastPathComponent() == directory else {
            throw VaultError.invalidFilename
        }
        return url
    }

    /// Encrypts `data` and writes it to disk. Returns the filename used.
    ///
    /// `meta` is required even while `BlobFormat.writeV2` is off, when it is
    /// accepted and not written. One signature rather than two overloads: the
    /// compiler then forces every caller, including ones added later, to supply
    /// metadata, and there is no second write path to drift from this one.
    ///
    /// The flag chooses framing only. At v2 the metadata is sealed into the
    /// blob so the file describes itself and can be identified independently
    /// of the central index.
    nonisolated func writeFile(id: UUID, data: Data, meta: BlobMeta, key: SymmetricKey) throws -> String {
        let filename = id.uuidString
        let url = try validatedFileURL(filename)

        let bytes = BlobFormat.writeV2
            ? try BlobEnvelope.seal(id: id, meta: meta, content: data, key: key)
            : try encrypt(data, key: key)

        try bytes.write(to: url, options: .atomic)
        return filename
    }

    /// Reads and decrypts a file from disk, in either on-disk format.
    ///
    /// Throws `VaultError.invalidFilename` before touching the filesystem when
    /// the name is not one this store could have written.
    ///
    /// A v2 blob is detected by its `AWB2` magic and opened through
    /// `BlobEnvelope`; anything else is a v1 bare AES-GCM box and takes the
    /// original path. Mixed vaults are valid for the whole migration window, so
    /// both must keep working indefinitely.
    ///
    /// The AAD identity comes from the filename, which `validatedFileURL` has
    /// already proved parses as a UUID. That is what makes a swapped blob fail:
    /// the bytes are bound to the name they were written under.
    nonisolated func readFile(filename: String, key: SymmetricKey) throws -> Data {
        let url = try validatedFileURL(filename)
        let stored = try Data(contentsOf: url)

        guard BlobEnvelope.isV2(stored) else {
            return try decrypt(stored, key: key)
        }
        guard let id = UUID(uuidString: filename) else {
            // Unreachable: validatedFileURL rejects a non-UUID name above.
            throw VaultError.invalidFilename
        }
        return try BlobEnvelope.open(id: id, data: stored, key: key).content
    }

    /// Reads a v2 blob's metadata without reading its content.
    ///
    /// Returns nil for a v1 blob, which carries no embedded metadata.
    ///
    /// **Reads only the header and the metadata box**, never the content.
    ///
    /// `metaLength` is untrusted input, so it is bounded before it is used to
    /// size a read, exactly as `BlobEnvelope` bounds it before slicing.
    ///
    /// Reads its own header rather than calling `readBlobHeader`: it must keep
    /// reading from the *same* handle to reach the metadata box, and delegating
    /// would open and close a second one.
    nonisolated func readFileMeta(filename: String, key: SymmetricKey) throws -> BlobMeta? {
        let url = try validatedFileURL(filename)
        guard let id = UUID(uuidString: filename) else { return nil }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        guard let header = try handle.read(upToCount: BlobEnvelope.headerLength),
              BlobEnvelope.isV2(header) else {
            return nil                      // v1, or too short to be v2
        }
        let metaLength = Int(header.subdata(in: 7..<11).withUnsafeBytes {
            UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))
        })
        guard metaLength > 0, metaLength <= BlobEnvelope.maxMetaLength else {
            throw VaultError.invalidBlobFormat
        }
        guard let metaBox = try handle.read(upToCount: metaLength),
              metaBox.count == metaLength else {
            throw VaultError.invalidBlobFormat
        }
        return try BlobEnvelope.openMeta(id: id, header: header, metaBox: metaBox, key: key)
    }

    /// Reads only a blob's leading header bytes, without loading the file.
    ///
    /// Returns however many bytes exist, up to a header's length, so a file
    /// shorter than a header yields a short `Data` rather than nil, and `isV2`
    /// rejects it on length. Nil means the file was empty.
    ///
    /// Reads at most the fixed header length because format detection requires
    /// only those leading bytes.
    nonisolated func readBlobHeader(at url: URL) throws -> Data? {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        return try handle.read(upToCount: BlobEnvelope.headerLength)
    }

    /// Deletes a file from disk.
    ///
    /// Throws only for an invalid filename. A valid name whose file is already
    /// gone is the common case and stays a silent no-op, so the error means one
    /// thing: the caller passed something this store could not have written.
    func deleteFile(filename: String) throws {
        let url = try validatedFileURL(filename)
        try? FileManager.default.removeItem(at: url)
    }

    // MARK: - Category index

    private nonisolated var indexURL: URL {
        vaultDirectory.appendingPathComponent("index")
    }

    /// Last-known-good copy of the main index.
    ///
    /// Written from the file **already on disk** before each save, never from
    /// the list about to be written. The spare is therefore one save behind.
    private nonisolated var indexBackupURL: URL {
        vaultDirectory.appendingPathComponent("index.bak")
    }



    /// Encrypts and saves the main vault's category index.
    /// Throws when the index could not be written; callers must surface that
    /// rather than report a change as saved.
    nonisolated func saveIndex(_ categories: [CategoryModel], key: SymmetricKey) throws {
        try writeIndex(categories, key: key, to: indexURL, backup: indexBackupURL)
    }

    /// Loads the main vault's category index, for display-only callers.
    /// Anything that must tell "empty" from "damaged" uses `loadIndexResult`.
    nonisolated func loadIndex(key: SymmetricKey) -> [CategoryModel] {
        loadIndexResult(key: key).categories
    }

    /// Loads the main index, distinguishing missing from damaged.
    nonisolated func loadIndexResult(key: SymmetricKey) -> IndexLoadResult {
        loadIndex(key: key, primary: indexURL, backup: indexBackupURL)
    }

    /// Atomically moves `source` onto `destination`, replacing it if present.
    ///
    /// POSIX `rename(2)`. Either the destination is the old file or it is the
    /// new one; there is no window where it is missing, and a failure performs
    /// no partial replacement. That defined behaviour is why this is used rather
    /// than `FileManager.replaceItemAt`, whose error path does not promise the
    /// destination is left where it was.
    ///
    /// Both paths must be on the same filesystem, which for two files in the
    /// vault directory they are.
    nonisolated func renameAtomically(from source: URL, to destination: URL) throws {
        // `errno` is captured inside the closure, immediately after the call.
        // Reading it later, while building an NSError, say, risks any
        // intervening Swift or Foundation work having overwritten it.
        let code: Int32 = source.withUnsafeFileSystemRepresentation { src in
            destination.withUnsafeFileSystemRepresentation { dst in
                guard let src, let dst else { return EINVAL }
                return rename(src, dst) == 0 ? 0 : errno
            }
        }
        guard code == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code),
                          userInfo: [NSLocalizedDescriptionKey:
                                        "rename failed: \(String(cString: strerror(code)))"])
        }
    }

    /// Encrypts a category index to disk using ChaCha20-Poly1305.
    ///
    /// **Copies the file already on disk to `backup` first**, never the list
    /// about to be written. The spare is therefore one save behind.
    /// Encode, seal, and write failures are reported to the caller.
    ///
    /// The spare copy is best-effort and deliberately not part of that: failing
    /// to refresh it does not lose the change being written, and refusing the
    /// save because the spare could not be updated would be worse than having a
    /// spare one save older.
    private nonisolated func writeIndex(_ categories: [CategoryModel], key: SymmetricKey,
                                        to url: URL, backup: URL) throws {
        let json = try JSONEncoder().encode(categories)
        let sealed = try ChaChaPoly.seal(json, using: key)

        let fm = FileManager.default
        if fm.fileExists(atPath: url.path) {
            try? fm.removeItem(at: backup)
            try? fm.copyItem(at: url, to: backup)
        }
        try sealed.combined.write(to: url, options: .atomic)
    }

    /// Loads an index while distinguishing an absent index from unreadable
    /// data, healing from the spare when the primary cannot be read.
    ///
    /// **Absence is never damage.** A new vault has no index. Damage means bytes
    /// exist and cannot be opened. Treating absence as damage blocks saves on a
    /// vault that is simply empty.
    private nonisolated func loadIndex(key: SymmetricKey, primary: URL, backup: URL) -> IndexLoadResult {
        let fm = FileManager.default
        let hasPrimary = fm.fileExists(atPath: primary.path)
        let hasBackup = fm.fileExists(atPath: backup.path)

        // Neither copy exists: a new vault, before its first import.
        guard hasPrimary || hasBackup else { return .missing }

        if hasPrimary, let categories = decodeIndex(key: key, from: primary) {
            return .ok(categories)
        }

        // The primary is missing or unreadable. Try the spare, and promote it
        // so the next save has a healthy file to copy from.
        //
        // Note the primary being *absent* is handled here rather than as
        // `.missing`: a vault whose index was deleted while the spare survived
        // still has a usable file list, and discarding it would throw away
        // folders and custom categories the spare still holds.
        if hasBackup, let categories = decodeIndex(key: key, from: backup) {
            if let data = try? Data(contentsOf: backup) {
                try? data.write(to: primary, options: .atomic)
            }
            return .ok(categories)
        }

        // At least one copy exists and nothing opened: damage, not emptiness.
        return .damaged
    }

    /// Decodes an index and returns nil when its bytes cannot be read,
    /// authenticated, or decoded.
    private nonisolated func decodeIndex(key: SymmetricKey, from url: URL) -> [CategoryModel]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        if let box = try? ChaChaPoly.SealedBox(combined: data),
           let json = try? ChaChaPoly.open(box, using: key),
           let categories = try? JSONDecoder().decode([CategoryModel].self, from: json) {
            return categories
        }
        // Fallback for legacy AES-GCM indexes.
        guard let json = try? decrypt(data, key: key),
              let categories = try? JSONDecoder().decode([CategoryModel].self, from: json)
        else { return nil }
        return categories
    }


    // MARK: - v1 to v2 migration

    /// Suffix for a blob being rewritten.
    ///
    /// Distinguishable from a blob (a bare UUID) and from the index files, so a
    /// leftover can be identified and swept. `validatedFileURL` already rejects
    /// it, since it is not a bare UUID: a temp file can never be read or deleted
    /// through the normal file path, which is correct.
    nonisolated static let migrationTempSuffix = ".migrating"

    /// Size of a blob on disk, or nil if it is absent.
    ///
    /// Ciphertext size, not plaintext: migration orders by the cost of the work,
    /// which is what will actually be read and written.
    nonisolated func blobSizeOnDisk(id: UUID) -> Int? {
        guard let url = try? validatedFileURL(id.uuidString),
              let values = try? url.resourceValues(forKeys: [.fileSizeKey]) else {
            return nil
        }
        return values.fileSize
    }

    /// One file's migration outcome, for a caller to count.
    enum MigrationStep: Equatable {
        /// Rewritten as v2.
        case migrated
        /// Already v2, or belongs to another context. Nothing to do.
        case skipped
        /// Could not be rewritten. The original is untouched and openable.
        case failed
    }

    /// Rewrites one v1 blob as a v2 envelope, taking its metadata from the index
    /// row that describes it.
    ///
    /// **Atomic.** The new blob is written to `<uuid>.migrating`, flushed, and
    /// then renamed over the original with POSIX `rename`. A crash leaves either
    /// the intact v1 blob or the complete v2 blob, never a partial file, and a
    /// failed rename performs no partial replacement, the original is still
    /// there and still readable.
    ///
    /// **Never destructive on failure.** Every early return leaves the original
    /// unchanged and readable.
    ///
    /// Metadata comes from the index rather than the blob, because a v1 blob has
    /// none. That is the only reason migration needs the index at all, and why
    /// it must not run while the index is damaged.
    nonisolated func migrateBlobToV2(id: UUID, meta: BlobMeta, key: SymmetricKey) -> MigrationStep {
        let filename = id.uuidString
        guard let url = try? validatedFileURL(filename) else { return .failed }

        // Decide from the bounded header before reading file content.
        guard let header = try? readBlobHeader(at: url) else { return .failed }
        // Already migrated, or written by a newer version. Not an error.
        guard !BlobEnvelope.isV2(header) else { return .skipped }

        guard let existing = try? Data(contentsOf: url) else { return .failed }

        // Only blobs this key can open are eligible. Re-sealing ciphertext from
        // another context under this key would make it inaccessible there.
        guard let content = try? decrypt(existing, key: key) else { return .skipped }

        // Take the true size from the plaintext, not the index row. Files
        // imported before `fileSize` existed record 0, and sealing that into the
        // envelope would make it permanent, the envelope becomes the record of
        // truth once the index is a rebuildable cache. Name, kind and date still
        // come from the index, which is their only source.
        let corrected = BlobMeta(originalName: meta.originalName,
                                 kind: meta.kind,
                                 createdAt: meta.createdAt,
                                 fileSize: content.count)

        guard let sealed = try? BlobEnvelope.seal(id: id, meta: corrected,
                                                  content: content, key: key) else {
            return .failed
        }

        let temp = vaultDirectory.appendingPathComponent(filename + Self.migrationTempSuffix)
        do {
            // Flush the contents before the rename, so the rename cannot reach
            // disk while the bytes it points at have not, which would replace a
            // readable blob with an empty one. This orders file contents against
            // the rename; it is not a claim of full power-loss durability, which
            // would additionally need the directory entry synced.
            try sealed.write(to: temp)
            let handle = try FileHandle(forWritingTo: temp)
            try handle.synchronize()
            try handle.close()

            // POSIX `rename` has defined failure semantics: no partial
            // replacement, so the destination is the old file or the new one,
            // never missing.
            try renameAtomically(from: temp, to: url)
            return .migrated
        } catch {
            // `rename` performs no partial replacement, so the original blob is
            // still exactly where it was and still readable.
            try? FileManager.default.removeItem(at: temp)
            return .failed
        }
    }

    /// Deletes any `.migrating` file left by an interrupted rewrite.
    ///
    /// Safe unconditionally: the original blob is intact by construction, so a
    /// temp file is always redundant. The suffix is not a valid UUID string, so
    /// normal blob enumeration ignores it until this housekeeping pass.
    @discardableResult
    nonisolated func sweepMigrationTempFiles() -> Int {
        guard let names = try? FileManager.default.contentsOfDirectory(
            atPath: vaultDirectory.path) else { return 0 }
        var swept = 0
        for name in names where name.hasSuffix(Self.migrationTempSuffix) {
            try? FileManager.default.removeItem(
                at: vaultDirectory.appendingPathComponent(name))
            swept += 1
        }
        return swept
    }


    // MARK: - Keychain helpers

    /// Reads a Keychain item, distinguishing "definitively absent" from "the
    /// read failed". `keychainRead` collapses both to nil, which is fine for
    /// callers that only need the value, but not for deciding whether a vault
    /// exists: treating a failed read as "absent" would let key material be
    /// created over a vault that already has some.
    nonisolated func keychainReadResult(account: String) -> KeychainReadResult {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String:  true,
            kSecMatchLimit as String:  kSecMatchLimitOne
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

    nonisolated func keychainRead(account: String) -> Data? {
        if case .found(let data) = keychainReadResult(account: account) { return data }
        return nil
    }

    /// Writes `data` to the Keychain. Returns true only when the underlying
    /// SecItem operation reports success, so callers can detect persistence failures.
    @discardableResult
    func keychainWrite(_ data: Data, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String:       kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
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

enum VaultError: Error, Equatable {
    case encryptionFailed
    case decryptionFailed
    case fileNotFound
    /// The filename is not one this store could have written. Distinct from
    /// `fileNotFound`: a missing file is ordinary, but an invalid name means the
    /// index is corrupt or a caller is passing something it should not.
    case invalidFilename
    /// The bytes are not a well-formed v2 blob envelope: wrong magic, unknown
    /// version or layout, or a length field that does not fit the file.
    /// Distinct from a failed decrypt, which means the framing was fine and the
    /// key or AAD was wrong.
    case invalidBlobFormat
}
