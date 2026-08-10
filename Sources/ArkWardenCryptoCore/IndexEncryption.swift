import Foundation
import CryptoKit

/// Byte-level encryption for the encoded vault index.
public enum IndexEncryption {
    public static func seal(_ encodedIndex: Data, key: SymmetricKey) throws -> Data {
        try ChaChaPoly.seal(encodedIndex, using: key).combined
    }

    public static func open(_ encryptedIndex: Data, key: SymmetricKey) -> Data? {
        if let box = try? ChaChaPoly.SealedBox(combined: encryptedIndex),
           let plaintext = try? ChaChaPoly.open(box, using: key) {
            return plaintext
        }

        return try? FileEncryption.openLegacy(encryptedIndex, key: key)
    }
}
