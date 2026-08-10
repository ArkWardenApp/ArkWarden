import Foundation
import CryptoKit
import CommonCrypto

/// Credential-key derivation over caller-supplied salt bytes.
@MainActor
public enum KeyDerivation {
    private static let iterations: UInt32 = 600_000
    private static let keyByteCount = 32

    /// Derives a key from decimal pattern nodes joined by hyphens.
    public static func pattern(_ pattern: [Int], salt: Data) -> SymmetricKey {
        let password = Data(pattern.map(String.init).joined(separator: "-").utf8)
        return pbkdf2(password: password, salt: salt)
    }

    /// Derives a key from lowercased, trimmed recovery words joined by spaces.
    public static func recoveryPhrase(_ words: [String], salt: Data) -> SymmetricKey {
        let canonical = words
            .map { $0.lowercased().trimmingCharacters(in: .whitespaces) }
            .joined(separator: " ")
        return pbkdf2(password: Data(canonical.utf8), salt: salt)
    }

    /// PBKDF2-HMAC-SHA256 with 600,000 iterations and a 256-bit result.
    public static func pbkdf2(password: Data, salt: Data) -> SymmetricKey {
        var derived = Data(count: keyByteCount)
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
                        iterations,
                        derivedPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        keyByteCount
                    )
                    precondition(status == kCCSuccess, "PBKDF2 derivation failed: \(status)")
                }
            }
        }
        return SymmetricKey(data: derived)
    }
}
