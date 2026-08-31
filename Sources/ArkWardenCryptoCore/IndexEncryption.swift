import Foundation
import CryptoKit

/// The vault context authenticated by a current encrypted-index envelope.
public enum IndexContext: UInt8, Equatable, Sendable {
    case main = 0
    case secondary = 1
}

/// Identity authenticated by a current encrypted-index envelope.
public struct IndexEnvelopeIdentity: Equatable, Sendable {
    public let context: IndexContext
    public let epoch: UUID
    public let generation: UInt64

    public init(context: IndexContext, epoch: UUID, generation: UInt64) {
        self.context = context
        self.epoch = epoch
        self.generation = generation
    }
}

/// A successfully opened stored index, including its on-disk format.
public enum OpenedIndex: Equatable, Sendable {
    case current(plaintext: Data, identity: IndexEnvelopeIdentity)
    case legacyChaChaPoly(plaintext: Data)
    case legacyAESGCM(plaintext: Data)
}

/// Errors produced by the encrypted-index byte format.
public enum IndexEncryptionError: Error, Equatable {
    case encryptionFailed
    case invalidFormat
    case unsupportedVersion
    case unexpectedContext
    case authenticationFailed
    case generationExhausted
}

/// Byte-level encryption for encoded vault indexes.
public enum IndexEncryption {
    /// The complete authenticated header length for an `AWI2` envelope.
    public static let v2HeaderLength = IndexEnvelope.headerLength

    /// Returns true for bytes that claim the current format by magic.
    ///
    /// This recognizes the magic at four bytes rather than requiring a complete
    /// header. A truncated `AWI2` value must fail as current format and must not
    /// be offered to either legacy reader.
    public static func isV2(_ data: Data) -> Bool {
        IndexEnvelope.hasCurrentMagic(data)
    }

    /// Returns the next nonzero generation or refuses overflow.
    public static func nextGeneration(after generation: UInt64) throws -> UInt64 {
        guard generation < UInt64.max else {
            throw IndexEncryptionError.generationExhausted
        }
        return generation + 1
    }

    /// Seals a current, versioned and context-bound index envelope.
    public static func seal(
        _ encodedIndex: Data,
        identity: IndexEnvelopeIdentity,
        key: SymmetricKey
    ) throws -> Data {
        try IndexEnvelope.seal(encodedIndex, identity: identity, key: key)
    }

    /// Opens a current envelope or explicitly classifies either released
    /// legacy format.
    ///
    /// Once `AWI2` magic is recognized, every failure is a current-format
    /// failure. Current bytes never fall through to a legacy reader.
    public static func openStored(
        _ encryptedIndex: Data,
        expectedContext: IndexContext,
        key: SymmetricKey
    ) throws -> OpenedIndex {
        let encryptedIndex = Data(encryptedIndex)
        if IndexEnvelope.hasCurrentMagic(encryptedIndex) {
            return try IndexEnvelope.open(
                encryptedIndex,
                expectedContext: expectedContext,
                key: key
            )
        }

        if let plaintext = try? openLegacyChaChaPoly(encryptedIndex, key: key) {
            return .legacyChaChaPoly(plaintext: plaintext)
        }
        if let plaintext = try? openLegacyAESGCM(encryptedIndex, key: key) {
            return .legacyAESGCM(plaintext: plaintext)
        }
        throw IndexEncryptionError.authenticationFailed
    }

    /// Explicit reader for the unframed ChaChaPoly index shipped before AWI2.
    public static func openLegacyChaChaPoly(
        _ encryptedIndex: Data,
        key: SymmetricKey
    ) throws -> Data {
        do {
            let box = try ChaChaPoly.SealedBox(combined: encryptedIndex)
            return try ChaChaPoly.open(box, using: key)
        } catch {
            throw IndexEncryptionError.authenticationFailed
        }
    }

    /// Explicit reader for the older unframed AES-GCM index.
    public static func openLegacyAESGCM(
        _ encryptedIndex: Data,
        key: SymmetricKey
    ) throws -> Data {
        do {
            return try FileEncryption.openUnauthenticatedBox(encryptedIndex, key: key)
        } catch {
            throw IndexEncryptionError.authenticationFailed
        }
    }

}

/// AWI2 byte contract.
private enum IndexEnvelope {
    static let magic = Data([0x41, 0x57, 0x49, 0x32])
    static let formatVersion: UInt16 = 2
    static let reserved: UInt8 = 0
    static let headerLength = 32
    /// ChaChaPoly's 12-byte nonce plus 16-byte tag. This stays format-local.
    static let combinedBoxOverhead = 12 + 16

    /// Exactly 18 UTF-8 bytes. Future domains that use this concatenation
    /// must also be 18 bytes or define a new construction.
    static let aadDomain = Data([
        0x61, 0x72, 0x6b, 0x77, 0x61, 0x72, 0x64, 0x65, 0x6e,
        0x2e, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x76, 0x32
    ])

    static func hasCurrentMagic(_ data: Data) -> Bool {
        data.count >= magic.count && data.prefix(magic.count) == magic
    }

    static func seal(
        _ plaintext: Data,
        identity: IndexEnvelopeIdentity,
        key: SymmetricKey
    ) throws -> Data {
        guard identity.generation > 0 else {
            throw IndexEncryptionError.invalidFormat
        }

        let header = makeHeader(identity: identity)
        do {
            let box = try ChaChaPoly.seal(
                plaintext,
                using: key,
                authenticating: aad(header: header)
            )
            var envelope = header
            envelope.append(box.combined)
            return envelope
        } catch {
            throw IndexEncryptionError.encryptionFailed
        }
    }

    static func open(
        _ envelope: Data,
        expectedContext: IndexContext,
        key: SymmetricKey
    ) throws -> OpenedIndex {
        let envelope = Data(envelope)
        let identity = try parseHeader(envelope)
        guard identity.context == expectedContext else {
            throw IndexEncryptionError.unexpectedContext
        }

        // parseHeader already proved the complete header and box-length floor.
        let sealedBytes = envelope.subdata(in: headerLength..<envelope.count)
        let box: ChaChaPoly.SealedBox
        do {
            box = try ChaChaPoly.SealedBox(combined: sealedBytes)
        } catch {
            throw IndexEncryptionError.invalidFormat
        }

        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(
                box,
                using: key,
                authenticating: aad(header: Data(envelope.prefix(headerLength)))
            )
        } catch {
            throw IndexEncryptionError.authenticationFailed
        }
        return .current(plaintext: plaintext, identity: identity)
    }

    private static func makeHeader(identity: IndexEnvelopeIdentity) -> Data {
        var header = Data()
        header.reserveCapacity(headerLength)
        header.append(magic)
        appendBigEndian(formatVersion, to: &header)
        header.append(identity.context.rawValue)
        header.append(reserved)
        withUnsafeBytes(of: identity.epoch.uuid) { header.append(contentsOf: $0) }
        appendBigEndian(identity.generation, to: &header)
        return header
    }

    private static func parseHeader(_ envelope: Data) throws -> IndexEnvelopeIdentity {
        let envelope = Data(envelope)
        guard hasCurrentMagic(envelope), envelope.count >= headerLength else {
            throw IndexEncryptionError.invalidFormat
        }

        let version = decodeUInt16(envelope, at: 4)
        guard version == formatVersion else {
            throw IndexEncryptionError.unsupportedVersion
        }
        guard let context = IndexContext(rawValue: envelope[6]) else {
            throw IndexEncryptionError.invalidFormat
        }
        guard envelope[7] == reserved else {
            throw IndexEncryptionError.invalidFormat
        }

        let epochBytes = envelope.subdata(in: 8..<24)
        let epochTuple = epochBytes.withUnsafeBytes {
            $0.loadUnaligned(as: uuid_t.self)
        }
        let generation = decodeUInt64(envelope, at: 24)
        guard generation > 0,
              envelope.count >= headerLength + combinedBoxOverhead else {
            throw IndexEncryptionError.invalidFormat
        }

        return IndexEnvelopeIdentity(
            context: context,
            epoch: UUID(uuid: epochTuple),
            generation: generation
        )
    }

    private static func aad(header: Data) -> Data {
        var data = aadDomain
        data.append(contentsOf: header)
        return data
    }

    private static func decodeUInt16(_ data: Data, at offset: Int) -> UInt16 {
        data.subdata(in: offset..<(offset + MemoryLayout<UInt16>.size))
            .withUnsafeBytes {
                UInt16(bigEndian: $0.loadUnaligned(as: UInt16.self))
            }
    }

    private static func decodeUInt64(_ data: Data, at offset: Int) -> UInt64 {
        data.subdata(in: offset..<(offset + MemoryLayout<UInt64>.size))
            .withUnsafeBytes {
                UInt64(bigEndian: $0.loadUnaligned(as: UInt64.self))
            }
    }

    private static func appendBigEndian<T: FixedWidthInteger>(
        _ value: T,
        to data: inout Data
    ) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }
}
