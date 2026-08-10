import Foundation
import CryptoKit

/// The file category stored in encrypted blob metadata.
public enum VaultFileKind: Codable, Hashable, CaseIterable {
    case photo, video, audio, document, other
}

/// Immutable metadata authenticated inside an encrypted file envelope.
public struct BlobMeta: Codable, Equatable {
    public let originalName: String
    public let kind: VaultFileKind
    public let createdAt: Date
    public let fileSize: Int

    public init(
        originalName: String,
        kind: VaultFileKind,
        createdAt: Date,
        fileSize: Int
    ) {
        self.originalName = originalName
        self.kind = kind
        self.createdAt = createdAt
        self.fileSize = fileSize
    }
}

/// Errors produced by the encrypted file format itself.
public enum FileEncryptionError: Error, Equatable {
    case encryptionFailed
    case invalidBlobFormat
}

/// Byte-level encryption for legacy files and the authenticated v2 envelope.
public enum FileEncryption {
    public static let v2HeaderLength = BlobEnvelope.headerLength
    public static let maximumSealedMetadataLength = BlobEnvelope.maxMetaLength

    public static func isV2(_ data: Data) -> Bool {
        BlobEnvelope.isV2(data)
    }

    public static func sealLegacy(_ plaintext: Data, key: SymmetricKey) throws -> Data {
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else {
            throw FileEncryptionError.encryptionFailed
        }
        return combined
    }

    public static func openLegacy(_ ciphertext: Data, key: SymmetricKey) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: key)
    }

    public static func sealV2(
        id: UUID,
        metadata: BlobMeta,
        content: Data,
        key: SymmetricKey
    ) throws -> Data {
        try BlobEnvelope.seal(id: id, metadata: metadata, content: content, key: key)
    }

    public static func openV2(
        id: UUID,
        data: Data,
        key: SymmetricKey
    ) throws -> (metadata: BlobMeta, content: Data) {
        try BlobEnvelope.open(id: id, data: data, key: key)
    }

    public static func openV2Metadata(
        id: UUID,
        data: Data,
        key: SymmetricKey
    ) throws -> BlobMeta {
        try BlobEnvelope.openMetadata(id: id, data: data, key: key)
    }

    public static func openV2Metadata(
        id: UUID,
        header: Data,
        sealedMetadata: Data,
        key: SymmetricKey
    ) throws -> BlobMeta {
        try BlobEnvelope.openMetadata(
            id: id,
            header: header,
            sealedMetadata: sealedMetadata,
            key: key
        )
    }
}

/// Internal implementation of the v2 encrypted file envelope.
private enum BlobEnvelope {
    static let magic = Data([0x41, 0x57, 0x42, 0x32])
    static let formatVersion: UInt16 = 2
    static let headerLength = 11
    static let maxMetaLength = 64 * 1024

    private enum ContentLayout: UInt8 {
        case contiguous = 0
        case chunked = 1
    }

    private static func aad(domain: String, id: UUID, chunkIndex: UInt32? = nil) -> Data {
        var data = Data("arkwarden.blob.v2.\(domain)".utf8)
        withUnsafeBytes(of: id.uuid) { data.append(contentsOf: $0) }
        data.append(contentsOf: withUnsafeBytes(of: formatVersion.bigEndian, Array.init))
        if let chunkIndex {
            data.append(contentsOf: withUnsafeBytes(of: chunkIndex.bigEndian, Array.init))
        }
        return data
    }

    private static func metadataAAD(id: UUID) -> Data {
        aad(domain: "meta", id: id)
    }

    private static func contentAAD(id: UUID) -> Data {
        aad(domain: "data", id: id)
    }

    static func isV2(_ data: Data) -> Bool {
        data.count >= headerLength && data.prefix(4) == magic
    }

    static func seal(
        id: UUID,
        metadata: BlobMeta,
        content: Data,
        key: SymmetricKey
    ) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let metadataJSON = try encoder.encode(metadata)

        let sealedMetadata = try AES.GCM.seal(
            metadataJSON,
            using: key,
            authenticating: metadataAAD(id: id)
        )
        let sealedContent = try AES.GCM.seal(
            content,
            using: key,
            authenticating: contentAAD(id: id)
        )
        guard let metadataBytes = sealedMetadata.combined,
              let contentBytes = sealedContent.combined else {
            throw FileEncryptionError.encryptionFailed
        }
        guard metadataBytes.count <= maxMetaLength else {
            throw FileEncryptionError.encryptionFailed
        }

        var output = Data()
        output.append(magic)
        output.append(contentsOf: withUnsafeBytes(of: formatVersion.bigEndian, Array.init))
        output.append(ContentLayout.contiguous.rawValue)
        output.append(
            contentsOf: withUnsafeBytes(of: UInt32(metadataBytes.count).bigEndian, Array.init)
        )
        output.append(metadataBytes)
        output.append(contentBytes)
        return output
    }

    static func openMetadata(id: UUID, data: Data, key: SymmetricKey) throws -> BlobMeta {
        let metadataBytes = try metadataSlice(of: data)
        return try openMetadata(
            id: id,
            header: data.prefix(headerLength),
            sealedMetadata: metadataBytes,
            key: key
        )
    }

    static func openMetadata(
        id: UUID,
        header: Data,
        sealedMetadata: Data,
        key: SymmetricKey
    ) throws -> BlobMeta {
        try validateHeader(header)
        let box = try AES.GCM.SealedBox(combined: sealedMetadata)
        let json = try AES.GCM.open(box, using: key, authenticating: metadataAAD(id: id))
        return try JSONDecoder().decode(BlobMeta.self, from: json)
    }

    static func open(
        id: UUID,
        data: Data,
        key: SymmetricKey
    ) throws -> (metadata: BlobMeta, content: Data) {
        let metadataBytes = try metadataSlice(of: data)

        let metadataBox = try AES.GCM.SealedBox(combined: metadataBytes)
        let metadataJSON = try AES.GCM.open(
            metadataBox,
            using: key,
            authenticating: metadataAAD(id: id)
        )
        let metadata = try JSONDecoder().decode(BlobMeta.self, from: metadataJSON)

        let contentBytes = data.subdata(
            in: (headerLength + metadataBytes.count)..<data.count
        )
        let contentBox = try AES.GCM.SealedBox(combined: contentBytes)
        let content = try AES.GCM.open(
            contentBox,
            using: key,
            authenticating: contentAAD(id: id)
        )
        return (metadata, content)
    }

    private static func metadataSlice(of data: Data) throws -> Data {
        let metadataLength = try validateHeader(data.prefix(headerLength))
        guard headerLength + metadataLength <= data.count else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return data.subdata(in: headerLength..<(headerLength + metadataLength))
    }

    @discardableResult
    private static func validateHeader(_ slice: Data) throws -> Int {
        let header = Data(slice)
        guard isV2(header) else {
            throw FileEncryptionError.invalidBlobFormat
        }

        let version = header.subdata(in: 4..<6).withUnsafeBytes {
            UInt16(bigEndian: $0.loadUnaligned(as: UInt16.self))
        }
        guard version == formatVersion else {
            throw FileEncryptionError.invalidBlobFormat
        }

        guard let layout = ContentLayout(rawValue: header[6]),
              layout == .contiguous else {
            throw FileEncryptionError.invalidBlobFormat
        }

        let metadataLength = Int(header.subdata(in: 7..<11).withUnsafeBytes {
            UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))
        })
        guard metadataLength > 0, metadataLength <= maxMetaLength else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return metadataLength
    }
}
