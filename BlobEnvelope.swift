import Foundation
import CryptoKit

// MARK: - Build gates

/// Compile-time gates for writing and migrating the authenticated blob format.
/// Readers support both formats independently of these settings.
enum BlobFormat {
    /// Write v2 envelopes for newly created blobs.
    static let writeV2 = true

    /// Upgrade existing v1 blobs to authenticated v2 envelopes in the
    /// background. Readers support a mixture of v1 and v2 files.
    static let migrateExisting = true
}

// MARK: - Metadata

/// Metadata carried inside each v2 blob, so the file describes itself and the
/// index becomes a cache rather than the only map to the files.
///
/// **Only immutable fields live here.** This mirrors the boundary `StoredFile`
/// already draws: `originalName`, `kind`, `createdAt`, and `fileSize` are `let`
/// and never reassigned anywhere in the app, while `folderID` is the sole `var`.
/// Organisation stays in the index, so a move or rename never rewrites a blob.
///
/// `filename` is deliberately absent: it is `id.uuidString`, so storing it here
/// would be circular (the blob is found *by* that name) and a second copy could
/// disagree with the first.
struct BlobMeta: Codable, Equatable {
    let originalName: String
    let kind: VaultFileKind
    let createdAt: Date
    let fileSize: Int

    init(originalName: String, kind: VaultFileKind, createdAt: Date, fileSize: Int) {
        self.originalName = originalName
        self.kind = kind
        self.createdAt = createdAt
        self.fileSize = fileSize
    }
}

// MARK: - Envelope

/// Reads and writes the v2 blob envelope.
///
/// A v1 blob is a bare `AES.GCM.combined` with no header. A v2 blob is framed,
/// so a reader can find where metadata ends without guessing, and carries its
/// own metadata so a lost index can be rebuilt from the files themselves.
///
/// ```
/// offset  size  field
/// 0       4     magic         "AWB2"
/// 4       2     formatVersion UInt16 big-endian
/// 6       1     contentLayout 0 = contiguous, 1 = chunked
/// 7       4     metaLength    UInt32 big-endian
/// 11      N     sealedMeta    AES-GCM sealed BlobMeta (JSON)
/// 11+N    ...   sealedContent AES-GCM sealed file bytes
/// ```
///
/// **Meta and content are sealed separately** so metadata can be read without
/// decrypting the file content.
///
/// **The header is not authenticated.** It is framing, not a security boundary:
/// a tampered `metaLength` produces a failed AEAD open, never a wrong plaintext.
/// Every length is bounds-checked before it is used to slice or allocate.
enum BlobEnvelope {

    // MARK: Constants

    /// Big-endian "AWB2". Matching magic identifies the authenticated
    /// envelope. Parsing or authentication failures are rejected.
    static let magic = Data([0x41, 0x57, 0x42, 0x32])

    static let formatVersion: UInt16 = 2

    /// Offset of `sealedMeta`: 4 magic + 2 version + 1 layout + 4 length.
    static let headerLength = 11

    /// Maximum size of the **sealed** metadata box, which is what the header
    /// records and what a reader allocates. `BlobMeta` encodes to a few hundred
    /// bytes, so 64 KB is generous; the point is bounding an
    /// attacker-influenced `UInt32` read from disk before any allocation.
    ///
    /// Writers bound the same quantity, after sealing. Bounding the plaintext
    /// instead would let a value just under the limit be written and then
    /// rejected on read, because AES-GCM adds a nonce and tag.
    static let maxMetaLength = 64 * 1024

    /// How the content after the metadata is laid out.
    enum ContentLayout: UInt8 {
        case contiguous = 0
        /// Reserved layout value. Readers reject layouts they do not implement.
        case chunked = 1
    }

    // MARK: AAD

    /// Additional authenticated data, defined in one place so the meta and
    /// content forms cannot drift apart.
    ///
    /// The domain separator is what stops a meta box being substituted for a
    /// content box. The UUID binds the ciphertext to its filename: a blob
    /// renamed to another UUID fails to open rather than decrypting as the
    /// wrong file.
    ///
    /// **Frozen once the first v2 blob ships.** Any change invalidates every
    /// blob already written.
    static func aad(domain: String, id: UUID, chunkIndex: UInt32? = nil) -> Data {
        var data = Data("arkwarden.blob.v2.\(domain)".utf8)
        withUnsafeBytes(of: id.uuid) { data.append(contentsOf: $0) }
        data.append(contentsOf: withUnsafeBytes(of: formatVersion.bigEndian, Array.init))
        if let chunkIndex {
            data.append(contentsOf: withUnsafeBytes(of: chunkIndex.bigEndian, Array.init))
        }
        return data
    }

    static func metaAAD(id: UUID) -> Data { aad(domain: "meta", id: id) }
    static func contentAAD(id: UUID) -> Data { aad(domain: "data", id: id) }

    // MARK: Detection

    /// Whether `data` is a v2 envelope. Anything else is read by the v1 path.
    static func isV2(_ data: Data) -> Bool {
        data.count >= headerLength && data.prefix(4) == magic
    }

    // MARK: Write

    /// Seals `meta` and `content` into a v2 envelope.
    ///
    /// Meta and content are separate `AES.GCM.seal` calls, so each gets its own
    /// random nonce. Never seal both under one nonce or derive the second from
    /// the first: reusing a (key, nonce) pair across two plaintexts breaks GCM
    /// completely, revealing their XOR and allowing forgery.
    static func seal(id: UUID, meta: BlobMeta, content: Data, key: SymmetricKey) throws -> Data {
        // Sorted keys so the same metadata always encodes to the same bytes.
        // Correctness does not depend on it, since `metaLength` is taken from
        // the sealed box and any ordering works. Stable encoding keeps the
        // metadata representation deterministic.
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let metaJSON = try encoder.encode(meta)

        let sealedMeta = try AES.GCM.seal(metaJSON, using: key,
                                          authenticating: metaAAD(id: id))
        let sealedContent = try AES.GCM.seal(content, using: key,
                                             authenticating: contentAAD(id: id))
        guard let metaBytes = sealedMeta.combined,
              let contentBytes = sealedContent.combined else {
            throw VaultError.encryptionFailed
        }
        // Bound what the reader will bound: the sealed box, not the plaintext.
        // Checking the plaintext instead would let a value just under the limit
        // be written and then refused on read, since GCM adds a nonce and tag.
        guard metaBytes.count <= maxMetaLength else {
            throw VaultError.encryptionFailed
        }

        var out = Data()
        out.append(magic)
        out.append(contentsOf: withUnsafeBytes(of: formatVersion.bigEndian, Array.init))
        out.append(ContentLayout.contiguous.rawValue)
        out.append(contentsOf: withUnsafeBytes(of: UInt32(metaBytes.count).bigEndian, Array.init))
        out.append(metaBytes)
        out.append(contentBytes)
        return out
    }

    // MARK: Read

    /// Reads only the metadata, without touching the content.
    ///
    /// Takes the complete blob. Callers reading from disk can use the header and
    /// metadata overload below to avoid reading content.
    static func openMeta(id: UUID, data: Data, key: SymmetricKey) throws -> BlobMeta {
        let metaBytes = try metaSlice(of: data)
        return try openMeta(id: id, header: data.prefix(headerLength), metaBox: metaBytes, key: key)
    }

    /// Opens metadata from pieces already read from disk.
    ///
    /// Lets a caller read 11 bytes, learn `metaLength`, read that many more, and
    /// stop, so the cost of listing a file is independent of its size. The
    /// header is still validated here, so a caller cannot skip those checks by
    /// choosing this entry point.
    static func openMeta(id: UUID, header: Data, metaBox: Data, key: SymmetricKey) throws -> BlobMeta {
        try validateHeader(header)
        let box = try AES.GCM.SealedBox(combined: metaBox)
        let json = try AES.GCM.open(box, using: key, authenticating: metaAAD(id: id))
        return try JSONDecoder().decode(BlobMeta.self, from: json)
    }

    /// Reads metadata and content together.
    static func open(id: UUID, data: Data, key: SymmetricKey) throws -> (meta: BlobMeta, content: Data) {
        let metaBytes = try metaSlice(of: data)

        let metaBox = try AES.GCM.SealedBox(combined: metaBytes)
        let json = try AES.GCM.open(metaBox, using: key, authenticating: metaAAD(id: id))
        let meta = try JSONDecoder().decode(BlobMeta.self, from: json)

        let contentBytes = data.subdata(in: (headerLength + metaBytes.count)..<data.count)
        let contentBox = try AES.GCM.SealedBox(combined: contentBytes)
        let content = try AES.GCM.open(contentBox, using: key, authenticating: contentAAD(id: id))
        return (meta, content)
    }

    // MARK: Framing

    /// Validates the header and returns the sealed-metadata bytes.
    ///
    /// Every length here is untrusted input read from disk, so it is bounded
    /// against both a constant maximum and the actual file size **before** it is
    /// used to allocate or slice. A length read from a file is input, not a fact.
    private static func metaSlice(of data: Data) throws -> Data {
        let metaLength = try validateHeader(data.prefix(headerLength))
        guard headerLength + metaLength <= data.count else {
            throw VaultError.invalidBlobFormat
        }
        return data.subdata(in: headerLength..<(headerLength + metaLength))
    }

    /// Validates the 11-byte header and returns the declared metadata length.
    ///
    /// Shared by both read paths so the checks cannot drift: the whole-blob
    /// entry point and the byte-range one must agree on what a valid header is.
    /// Every field here is untrusted input read from disk.
    @discardableResult
    private static func validateHeader(_ slice: Data) throws -> Int {
        // Re-base: a caller may pass a slice (from `prefix`), whose indices do
        // not start at zero, and `subdata(in:)` uses absolute indices.
        let header = Data(slice)
        guard isV2(header) else { throw VaultError.invalidBlobFormat }

        let version = header.subdata(in: 4..<6).withUnsafeBytes {
            UInt16(bigEndian: $0.loadUnaligned(as: UInt16.self))
        }
        guard version == formatVersion else { throw VaultError.invalidBlobFormat }

        guard let layout = ContentLayout(rawValue: header[6]),
              layout == .contiguous else {
            // .chunked is reserved and has no reader yet.
            throw VaultError.invalidBlobFormat
        }

        let metaLength = Int(header.subdata(in: 7..<11).withUnsafeBytes {
            UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))
        })
        guard metaLength > 0, metaLength <= maxMetaLength else {
            throw VaultError.invalidBlobFormat
        }
        return metaLength
    }
}
