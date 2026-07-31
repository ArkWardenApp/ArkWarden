import Foundation

/// Types used when encoding and decoding the encrypted vault index.
/// Included so VaultStore.swift can be read in context. These match the
/// Codable shapes written by the ArkWarden app.

enum VaultFileKind: String, Hashable, Codable {
    case photo, video, audio, document, other
}

enum CategoryColor: String, Codable {
    case violet, gold, teal, blue, rose, slate
}

struct StoredFile: Identifiable, Hashable, Codable {
    let id: UUID
    let filename: String
    let originalName: String
    let kind: VaultFileKind
    var folderID: UUID?
    let createdAt: Date
    let fileSize: Int

    init(id: UUID = UUID(), filename: String, originalName: String, kind: VaultFileKind, folderID: UUID? = nil, createdAt: Date = Date(), fileSize: Int = 0) {
        self.id = id
        self.filename = filename
        self.originalName = originalName
        self.kind = kind
        self.folderID = folderID
        self.createdAt = createdAt
        self.fileSize = fileSize
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        filename = try c.decode(String.self, forKey: .filename)
        originalName = try c.decode(String.self, forKey: .originalName)
        kind = try c.decode(VaultFileKind.self, forKey: .kind)
        folderID = try? c.decode(UUID.self, forKey: .folderID)
        createdAt = (try? c.decode(Date.self, forKey: .createdAt)) ?? Date.distantPast
        fileSize = (try? c.decode(Int.self, forKey: .fileSize)) ?? 0
    }
}

struct FolderModel: Identifiable, Hashable, Codable {
    let id: UUID
    var name: String

    init(id: UUID = UUID(), name: String) {
        self.id = id
        self.name = name
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
    }

    private enum CodingKeys: String, CodingKey { case id, name }
}

struct CategoryModel: Identifiable, Hashable, Codable {
    let id: UUID
    var name: String
    var icon: String
    var color: CategoryColor
    var folders: [FolderModel]
    var files: [StoredFile]
    var kind: Kind
    /// Stable, language-independent identity for built-in categories, so a
    /// category matches on import regardless of the app's language at
    /// creation time. `nil` for custom categories and for built-in
    /// categories written before this field existed.
    var builtInKind: VaultFileKind?

    enum Kind: Codable {
        case builtIn
        case custom
    }

    init(id: UUID = UUID(), name: String, icon: String, color: CategoryColor, folders: [FolderModel] = [], files: [StoredFile] = [], kind: Kind = .custom, builtInKind: VaultFileKind? = nil) {
        self.id = id
        self.name = name
        self.icon = icon
        self.color = color
        self.folders = folders
        self.files = files
        self.kind = kind
        self.builtInKind = builtInKind
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        icon = try c.decode(String.self, forKey: .icon)
        color = try c.decode(CategoryColor.self, forKey: .color)
        folders = (try? c.decode([FolderModel].self, forKey: .folders)) ?? []
        files = (try? c.decode([StoredFile].self, forKey: .files)) ?? []
        kind = (try? c.decode(Kind.self, forKey: .kind)) ?? .custom
        builtInKind = try? c.decode(VaultFileKind?.self, forKey: .builtInKind)
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, icon, color, folders, files, kind, builtInKind
    }
}
