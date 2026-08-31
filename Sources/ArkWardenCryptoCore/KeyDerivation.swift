import Foundation
import CryptoKit
import CommonCrypto

/// Errors from credential-key derivation.
public enum KeyDerivationError: Error, Equatable {
    case emptyPassword
    case emptySalt
    case derivationFailed
}

/// Credential-key derivation over caller-supplied salt bytes.
@MainActor
public enum KeyDerivation {
    private static let iterations: UInt32 = 600_000
    private static let keyByteCount = 32

    /// Derives a key from decimal pattern nodes joined by hyphens.
    public static func pattern(_ pattern: [Int], salt: Data) throws -> SymmetricKey {
        let password = Data(pattern.map(String.init).joined(separator: "-").utf8)
        return try pbkdf2(password: password, salt: salt)
    }

    /// Derives a key from lowercased, trimmed recovery words joined by spaces.
    public static func recoveryPhrase(_ words: [String], salt: Data) throws -> SymmetricKey {
        let canonical = words
            .map { $0.lowercased().trimmingCharacters(in: .whitespaces) }
            .joined(separator: " ")
        return try pbkdf2(password: Data(canonical.utf8), salt: salt)
    }

    /// PBKDF2-HMAC-SHA256 with 600,000 iterations and a 256-bit result.
    ///
    /// Empty password or salt throws. A non-success CommonCrypto status throws
    /// `derivationFailed` instead of trapping. Grid rules, BIP-39, and lockout
    /// stay with the caller. CommonCrypto itself accepts empty inputs; this
    /// method refuses them before that call.
    public static func pbkdf2(password: Data, salt: Data) throws -> SymmetricKey {
        guard !password.isEmpty else { throw KeyDerivationError.emptyPassword }
        guard !salt.isEmpty else { throw KeyDerivationError.emptySalt }

        var derived = Data(count: keyByteCount)
        let status = derived.withUnsafeMutableBytes { derivedPtr in
            password.withUnsafeBytes { passwordPtr in
                salt.withUnsafeBytes { saltPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordPtr.baseAddress?.assumingMemoryBound(to: Int8.self),
                        password.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        derivedPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        keyByteCount
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw KeyDerivationError.derivationFailed
        }
        return SymmetricKey(data: derived)
    }
}
