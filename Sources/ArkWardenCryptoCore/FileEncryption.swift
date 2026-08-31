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

/// The encrypted layout identified from a bounded file header and file size.
public enum FileEncryptionLayout: Equatable, Sendable {
    case legacyV1
    case contiguousV2
    case chunkedV2
}

/// Information that can be derived without reading a blob's payload.
public struct FileEncryptionInspection: Equatable, Sendable {
    public let layout: FileEncryptionLayout

    /// Exact for either one-box layout. Chunked files return nil because their
    /// authenticated plaintext size lives in encrypted metadata.
    public let estimatedPlaintextLength: Int?

    fileprivate init(
        layout: FileEncryptionLayout,
        estimatedPlaintextLength: Int?
    ) {
        self.layout = layout
        self.estimatedPlaintextLength = estimatedPlaintextLength
    }
}

/// Byte-level encryption for legacy files and the authenticated v2 envelope.
public enum FileEncryption {
    public static let v2HeaderLength = BlobEnvelope.headerLength
    public static let maximumSealedMetadataLength = BlobEnvelope.maxMetaLength
    public static let v2ChunkPlaintextLength = BlobEnvelope.chunkPlaintextLength
    public static let maximumV2SealedChunkLength = BlobEnvelope.maxSealedChunkLength

    public static func isV2(_ data: Data) -> Bool {
        BlobEnvelope.isV2(data)
    }

    /// Classifies a stored blob and estimates one-box plaintext length from a
    /// bounded header and the on-disk byte count.
    ///
    /// This method does not authenticate the file. Callers use it only to
    /// enforce allocation limits before opening a legacy or contiguous box.
    public static func inspectStoredFile(
        header: Data,
        totalSealedLength: Int
    ) throws -> FileEncryptionInspection {
        try BlobEnvelope.inspectStoredFile(
            header: header,
            totalSealedLength: totalSealedLength
        )
    }

    /// Combined-nonce AES-GCM box with no domain AAD. Remaining production
    /// use is leftover files and key wraps. New file blobs should use
    /// `sealV2` or `sealV2Chunked`.
    public static func sealUnauthenticatedBox(_ plaintext: Data, key: SymmetricKey) throws -> Data {
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else {
            throw FileEncryptionError.encryptionFailed
        }
        return combined
    }

    @available(*, deprecated, message: "Use sealV2 or sealV2Chunked for new file blobs. Leftover files and key wraps should call sealUnauthenticatedBox.")
    public static func sealLegacy(_ plaintext: Data, key: SymmetricKey) throws -> Data {
        try sealUnauthenticatedBox(plaintext, key: key)
    }

    /// Reader for combined-nonce AES-GCM boxes with no domain AAD. Remaining
    /// production use is leftover files and key wraps. Versioned blobs should
    /// use `openV2` or `openV2Stream`.
    public static func openUnauthenticatedBox(_ ciphertext: Data, key: SymmetricKey) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: key)
    }

    @available(*, deprecated, message: "Use openV2 or openV2Stream for versioned blobs. Leftover files and key wraps should call openUnauthenticatedBox.")
    public static func openLegacy(_ ciphertext: Data, key: SymmetricKey) throws -> Data {
        try openUnauthenticatedBox(ciphertext, key: key)
    }

    /// Seals a contiguous v2 envelope.
    ///
    /// `metadata.fileSize` must equal `content.count`. A mismatch would mint a
    /// self-inconsistent envelope; this method throws `invalidBlobFormat`
    /// instead. App import already matches the two; this check is for external
    /// callers of the public API.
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

    /// Writes a chunked v2 envelope without taking ownership of files or URLs.
    ///
    /// The caller supplies bounded byte I/O, normally backed by app-owned file
    /// handles. A reader may return fewer bytes than requested, but must never
    /// return more; an empty result means EOF. Closure errors propagate.
    public static func sealV2Chunked(
        id: UUID,
        metadata: BlobMeta,
        key: SymmetricKey,
        readPlaintext: (_ maximumCount: Int) throws -> Data,
        writeSealed: (_ bytes: Data) throws -> Void
    ) throws {
        try BlobEnvelope.sealChunked(
            id: id,
            metadata: metadata,
            key: key,
            readPlaintext: readPlaintext,
            writeSealed: writeSealed
        )
    }

    /// Opens either v2 layout through caller-owned byte I/O.
    ///
    /// Chunked content is authenticated and emitted one bounded chunk at a
    /// time. The contiguous compatibility layout remains a single AES-GCM box
    /// and therefore still requires whole-box memory internally.
    ///
    /// Authenticated chunk plaintext may be written to `writePlaintext` before
    /// the trailing or `fileSize` check. Callers must treat the destination as
    /// unpublished until this method returns. This method does not roll back
    /// bytes already given to `writePlaintext`.
    public static func openV2Stream(
        id: UUID,
        key: SymmetricKey,
        readSealed: (_ maximumCount: Int) throws -> Data,
        writePlaintext: (_ bytes: Data) throws -> Void
    ) throws -> BlobMeta {
        try BlobEnvelope.openStream(
            id: id,
            key: key,
            readSealed: readSealed,
            writePlaintext: writePlaintext
        )
    }
}

/// Internal implementation of the v2 encrypted file envelope.
private enum BlobEnvelope {
    static let magic = Data([0x41, 0x57, 0x42, 0x32])
    static let formatVersion: UInt16 = 2
    static let headerLength = 11
    static let maxMetaLength = 64 * 1024
    static let chunkPlaintextLength = 1024 * 1024
    static let aesGCMCombinedOverhead = 12 + 16
    static let maxSealedChunkLength = chunkPlaintextLength + aesGCMCombinedOverhead

    private enum ContentLayout: UInt8 {
        case contiguous = 0
        case chunked = 1
    }

    private struct Header {
        let layout: ContentLayout
        let metadataLength: Int
    }

    private static func aad(domain: String, id: UUID) -> Data {
        var data = Data("arkwarden.blob.v2.\(domain)".utf8)
        withUnsafeBytes(of: id.uuid) { data.append(contentsOf: $0) }
        data.append(contentsOf: withUnsafeBytes(of: formatVersion.bigEndian, Array.init))
        return data
    }

    private static func metadataAAD(id: UUID) -> Data {
        aad(domain: "meta", id: id)
    }

    private static func contentAAD(id: UUID) -> Data {
        aad(domain: "data", id: id)
    }

    private static func chunkContentAAD(
        id: UUID,
        chunkCount: UInt32,
        chunkIndex: UInt32
    ) -> Data {
        var data = contentAAD(id: id)
        appendBigEndian(chunkCount, to: &data)
        appendBigEndian(chunkIndex, to: &data)
        return data
    }

    static func isV2(_ data: Data) -> Bool {
        data.count >= headerLength && data.prefix(4) == magic
    }

    static func inspectStoredFile(
        header: Data,
        totalSealedLength: Int
    ) throws -> FileEncryptionInspection {
        guard totalSealedLength >= 0 else {
            throw FileEncryptionError.invalidBlobFormat
        }

        guard isV2(header) else {
            guard totalSealedLength >= aesGCMCombinedOverhead else {
                throw FileEncryptionError.invalidBlobFormat
            }
            return FileEncryptionInspection(
                layout: .legacyV1,
                estimatedPlaintextLength: totalSealedLength - aesGCMCombinedOverhead
            )
        }

        let parsed = try validateHeader(header)
        let (metadataEnd, metadataOverflow) = headerLength.addingReportingOverflow(
            parsed.metadataLength
        )
        guard !metadataOverflow else {
            throw FileEncryptionError.invalidBlobFormat
        }

        switch parsed.layout {
        case .contiguous:
            let (minimumLength, contentOverflow) = metadataEnd.addingReportingOverflow(
                aesGCMCombinedOverhead
            )
            guard !contentOverflow, totalSealedLength >= minimumLength else {
                throw FileEncryptionError.invalidBlobFormat
            }
            return FileEncryptionInspection(
                layout: .contiguousV2,
                estimatedPlaintextLength: totalSealedLength - metadataEnd
                    - aesGCMCombinedOverhead
            )

        case .chunked:
            let (minimumLength, countOverflow) = metadataEnd.addingReportingOverflow(
                MemoryLayout<UInt32>.size
            )
            guard !countOverflow, totalSealedLength >= minimumLength else {
                throw FileEncryptionError.invalidBlobFormat
            }
            return FileEncryptionInspection(
                layout: .chunkedV2,
                estimatedPlaintextLength: nil
            )
        }
    }

    /// Seals a contiguous v2 envelope. `metadata.fileSize` must equal
    /// `content.count` or this throws `invalidBlobFormat`.
    static func seal(
        id: UUID,
        metadata: BlobMeta,
        content: Data,
        key: SymmetricKey
    ) throws -> Data {
        guard metadata.fileSize == content.count else {
            throw FileEncryptionError.invalidBlobFormat
        }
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

    static func sealChunked(
        id: UUID,
        metadata: BlobMeta,
        key: SymmetricKey,
        readPlaintext: (_ maximumCount: Int) throws -> Data,
        writeSealed: (_ bytes: Data) throws -> Void
    ) throws {
        let chunkCount = try validatedChunkCount(forFileSize: metadata.fileSize)
        let metadataJSON = try encodedMetadata(metadata)
        let sealedMetadata = try AES.GCM.seal(
            metadataJSON,
            using: key,
            authenticating: metadataAAD(id: id)
        )
        guard let metadataBytes = sealedMetadata.combined,
              !metadataBytes.isEmpty,
              metadataBytes.count <= maxMetaLength,
              let metadataLength = UInt32(exactly: metadataBytes.count) else {
            throw FileEncryptionError.encryptionFailed
        }

        var prefix = Data()
        prefix.append(magic)
        appendBigEndian(formatVersion, to: &prefix)
        prefix.append(ContentLayout.chunked.rawValue)
        appendBigEndian(metadataLength, to: &prefix)
        prefix.append(metadataBytes)
        appendBigEndian(chunkCount, to: &prefix)
        try writeSealed(prefix)

        for chunkIndex in 0..<chunkCount {
            let expectedLength = try expectedPlaintextLength(
                fileSize: metadata.fileSize,
                chunkCount: chunkCount,
                chunkIndex: chunkIndex
            )
            let plaintext = try readExactly(
                expectedLength,
                read: readPlaintext,
                prematureEOFIsInvalid: true
            )
            let sealed = try AES.GCM.seal(
                plaintext,
                using: key,
                authenticating: chunkContentAAD(
                    id: id,
                    chunkCount: chunkCount,
                    chunkIndex: chunkIndex
                )
            )
            guard let sealedBytes = sealed.combined,
                  sealedBytes.count == expectedLength + aesGCMCombinedOverhead,
                  sealedBytes.count <= maxSealedChunkLength,
                  let sealedLength = UInt32(exactly: sealedBytes.count) else {
                throw FileEncryptionError.encryptionFailed
            }

            var framedChunk = Data()
            appendBigEndian(sealedLength, to: &framedChunk)
            framedChunk.append(sealedBytes)
            try writeSealed(framedChunk)
        }

        let trailing = try checkedRead(maximumCount: 1, read: readPlaintext)
        guard trailing.isEmpty else {
            throw FileEncryptionError.invalidBlobFormat
        }
    }

    static func openMetadata(id: UUID, data: Data, key: SymmetricKey) throws -> BlobMeta {
        let data = Data(data)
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
        let parsed = try validateHeader(header)
        guard sealedMetadata.count == parsed.metadataLength else {
            throw FileEncryptionError.invalidBlobFormat
        }
        let box = try AES.GCM.SealedBox(combined: sealedMetadata)
        let json = try AES.GCM.open(box, using: key, authenticating: metadataAAD(id: id))
        return try JSONDecoder().decode(BlobMeta.self, from: json)
    }

    static func open(
        id: UUID,
        data: Data,
        key: SymmetricKey
    ) throws -> (metadata: BlobMeta, content: Data) {
        let data = Data(data)
        var offset = 0
        var content = Data()
        let metadata = try openStream(
            id: id,
            key: key,
            readSealed: { maximumCount in
                guard offset < data.count else { return Data() }
                let count = min(maximumCount, data.count - offset)
                let end = offset + count
                defer { offset = end }
                return data.subdata(in: offset..<end)
            },
            writePlaintext: { content.append($0) }
        )
        return (metadata, content)
    }

    static func openStream(
        id: UUID,
        key: SymmetricKey,
        readSealed: (_ maximumCount: Int) throws -> Data,
        writePlaintext: (_ bytes: Data) throws -> Void
    ) throws -> BlobMeta {
        let headerBytes = try readExactly(
            headerLength,
            read: readSealed,
            prematureEOFIsInvalid: true
        )
        let header = try validateHeader(headerBytes)
        let metadataBytes = try readExactly(
            header.metadataLength,
            read: readSealed,
            prematureEOFIsInvalid: true
        )
        let metadata = try openMetadata(
            id: id,
            header: headerBytes,
            sealedMetadata: metadataBytes,
            key: key
        )

        switch header.layout {
        case .contiguous:
            var sealedContent = Data()
            while true {
                let bytes = try checkedRead(
                    maximumCount: maxSealedChunkLength,
                    read: readSealed
                )
                guard !bytes.isEmpty else { break }
                sealedContent.append(bytes)
            }
            let box = try AES.GCM.SealedBox(combined: sealedContent)
            let plaintext = try AES.GCM.open(
                box,
                using: key,
                authenticating: contentAAD(id: id)
            )
            guard plaintext.count == metadata.fileSize else {
                throw FileEncryptionError.invalidBlobFormat
            }
            try writePlaintext(plaintext)

        case .chunked:
            let countBytes = try readExactly(
                MemoryLayout<UInt32>.size,
                read: readSealed,
                prematureEOFIsInvalid: true
            )
            let chunkCount = decodeUInt32(countBytes)
            let expectedCount = try validatedChunkCount(forFileSize: metadata.fileSize)
            guard chunkCount == expectedCount else {
                throw FileEncryptionError.invalidBlobFormat
            }

            var totalPlaintextBytes: UInt64 = 0
            for chunkIndex in 0..<chunkCount {
                let expectedPlaintext = try expectedPlaintextLength(
                    fileSize: metadata.fileSize,
                    chunkCount: chunkCount,
                    chunkIndex: chunkIndex
                )
                let lengthBytes = try readExactly(
                    MemoryLayout<UInt32>.size,
                    read: readSealed,
                    prematureEOFIsInvalid: true
                )
                let sealedLength = decodeUInt32(lengthBytes)
                guard sealedLength == UInt32(expectedPlaintext + aesGCMCombinedOverhead),
                      sealedLength <= UInt32(maxSealedChunkLength) else {
                    throw FileEncryptionError.invalidBlobFormat
                }

                let sealedBytes = try readExactly(
                    Int(sealedLength),
                    read: readSealed,
                    prematureEOFIsInvalid: true
                )
                let box = try AES.GCM.SealedBox(combined: sealedBytes)
                let plaintext = try AES.GCM.open(
                    box,
                    using: key,
                    authenticating: chunkContentAAD(
                        id: id,
                        chunkCount: chunkCount,
                        chunkIndex: chunkIndex
                    )
                )
                guard plaintext.count == expectedPlaintext else {
                    throw FileEncryptionError.invalidBlobFormat
                }
                totalPlaintextBytes = try checkedAdd(
                    totalPlaintextBytes,
                    UInt64(plaintext.count)
                )
                try writePlaintext(plaintext)
            }

            let trailing = try checkedRead(maximumCount: 1, read: readSealed)
            guard trailing.isEmpty,
                  totalPlaintextBytes == UInt64(metadata.fileSize) else {
                throw FileEncryptionError.invalidBlobFormat
            }
        }

        return metadata
    }

    private static func metadataSlice(of data: Data) throws -> Data {
        let data = Data(data)
        let header = try validateHeader(data.prefix(headerLength))
        guard headerLength + header.metadataLength <= data.count else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return data.subdata(in: headerLength..<(headerLength + header.metadataLength))
    }

    private static func validateHeader(_ slice: Data) throws -> Header {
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

        guard let layout = ContentLayout(rawValue: header[6]) else {
            throw FileEncryptionError.invalidBlobFormat
        }

        let metadataLength = Int(header.subdata(in: 7..<11).withUnsafeBytes {
            UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))
        })
        guard metadataLength > 0, metadataLength <= maxMetaLength else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return Header(layout: layout, metadataLength: metadataLength)
    }

    private static func encodedMetadata(_ metadata: BlobMeta) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(metadata)
    }

    private static func validatedChunkCount(forFileSize fileSize: Int) throws -> UInt32 {
        guard fileSize >= 0 else {
            throw FileEncryptionError.invalidBlobFormat
        }

        let size = UInt64(fileSize)
        let chunkSize = UInt64(chunkPlaintextLength)
        let (maximumFileSize, overflow) = UInt64(UInt32.max).multipliedReportingOverflow(
            by: chunkSize
        )
        guard !overflow, size <= maximumFileSize else {
            throw FileEncryptionError.invalidBlobFormat
        }
        guard size > 0 else { return 0 }

        let quotient = size / chunkSize
        let remainder = size % chunkSize
        let count = quotient + (remainder == 0 ? 0 : 1)
        guard let result = UInt32(exactly: count) else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return result
    }

    private static func expectedPlaintextLength(
        fileSize: Int,
        chunkCount: UInt32,
        chunkIndex: UInt32
    ) throws -> Int {
        guard chunkCount > 0, chunkIndex < chunkCount else {
            throw FileEncryptionError.invalidBlobFormat
        }
        let size = UInt64(fileSize)
        if chunkIndex < chunkCount - 1 {
            return chunkPlaintextLength
        }

        let precedingChunks = UInt64(chunkCount - 1)
        let (precedingBytes, overflow) = precedingChunks.multipliedReportingOverflow(
            by: UInt64(chunkPlaintextLength)
        )
        guard !overflow, size > precedingBytes else {
            throw FileEncryptionError.invalidBlobFormat
        }
        let remaining = size - precedingBytes
        guard remaining <= UInt64(chunkPlaintextLength),
              let result = Int(exactly: remaining) else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return result
    }

    private static func checkedRead(
        maximumCount: Int,
        read: (_ maximumCount: Int) throws -> Data
    ) throws -> Data {
        guard maximumCount > 0 else {
            throw FileEncryptionError.invalidBlobFormat
        }
        let bytes = try read(maximumCount)
        guard bytes.count <= maximumCount else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return bytes
    }

    private static func readExactly(
        _ count: Int,
        read: (_ maximumCount: Int) throws -> Data,
        prematureEOFIsInvalid: Bool
    ) throws -> Data {
        guard count >= 0 else {
            throw FileEncryptionError.invalidBlobFormat
        }
        guard count > 0 else { return Data() }

        var output = Data()
        output.reserveCapacity(count)
        while output.count < count {
            let bytes = try checkedRead(
                maximumCount: count - output.count,
                read: read
            )
            guard !bytes.isEmpty else {
                if prematureEOFIsInvalid {
                    throw FileEncryptionError.invalidBlobFormat
                }
                return output
            }
            output.append(bytes)
        }
        return output
    }

    private static func checkedAdd(_ lhs: UInt64, _ rhs: UInt64) throws -> UInt64 {
        let (result, overflow) = lhs.addingReportingOverflow(rhs)
        guard !overflow else {
            throw FileEncryptionError.invalidBlobFormat
        }
        return result
    }

    private static func decodeUInt32(_ data: Data) -> UInt32 {
        data.withUnsafeBytes {
            UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))
        }
    }

    private static func appendBigEndian<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }
}
