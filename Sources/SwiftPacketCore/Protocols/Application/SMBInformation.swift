import Foundation

/// What a query or a change is about (MS-SMB2 §2.2.37).
public struct SMB2InformationLevel: Sendable, Hashable {
    /// 1 for a file, 2 for its volume, 3 for its security and 4 for quotas.
    public let type: UInt8
    /// The format, which counts on its own for each type.
    public let level: UInt8
    public init(type: UInt8, level: UInt8) { (self.type, self.level) = (type, level) }
}

/// The values of a file or a volume (MS-FSCC §2.4 and §2.5).
public enum SMB2Information: Sendable, Equatable {
    public struct Basic: Sendable, Equatable {
        /// `nil` leaves the old time in a change.
        public let created: Date?
        public let accessed: Date?
        public let written: Date?
        public let changed: Date?
        public let attributes: UInt32

        init(_ reader: inout ByteReader) throws {
            created = try reader.readWindowsTime()
            accessed = try reader.readWindowsTime()
            written = try reader.readWindowsTime()
            changed = try reader.readWindowsTime()
            attributes = try reader.readUInt32LE()
        }
    }
    public struct Standard: Sendable, Equatable {
        public let allocated: UInt64
        public let size: UInt64
        public let links: UInt32
        public let isDeletePending: Bool
        public let isDirectory: Bool

        init(_ reader: inout ByteReader) throws {
            (allocated, size) = (try reader.readUnsignedLE(8), try reader.readUnsignedLE(8))
            links = try reader.readUInt32LE()
            isDeletePending = try reader.readUInt8() != 0
            isDirectory = try reader.readUInt8() != 0
        }
    }

    case basic(Basic)
    case standard(Standard)
    case rename(to: String, replaces: Bool)
    case disposition(deletes: Bool)
    case endOfFile(UInt64)
    /// The name is cut off if the reply says that it had no room.
    case all(Basic, Standard, fileNumber: UInt64, access: UInt32, position: UInt64, name: String)
    case streams([(name: String, size: UInt64)])
    case volume(created: Date?, serial: UInt32, label: String)
    /// Sizes in allocation units.
    case volumeSize(total: UInt64, available: UInt64, sectorsPerUnit: UInt32, bytesPerSector: UInt32)
    case volumeAttributes(UInt32, maximumName: UInt32, system: String)
    case security(WindowsSecurityDescriptor)
    case other(Data)

    public static func == (left: SMB2Information, right: SMB2Information) -> Bool {
        switch (left, right) {
        case (.basic(let a), .basic(let b)): a == b
        case (.standard(let a), .standard(let b)): a == b
        case (.rename(let a, let b), .rename(let c, let d)): a == c && b == d
        case (.disposition(let a), .disposition(let b)): a == b
        case (.endOfFile(let a), .endOfFile(let b)): a == b
        case (.all(let a, let b, let c, let d, let e, let f), .all(let g, let h, let i, let j, let k, let l)):
            a == g && b == h && c == i && d == j && e == k && f == l
        case (.streams(let a), .streams(let b)): a.elementsEqual(b) { $0.name == $1.name && $0.size == $1.size }
        case (.volume(let a, let b, let c), .volume(let d, let e, let f)): a == d && b == e && c == f
        case (.volumeSize(let a, let b, let c, let d), .volumeSize(let e, let f, let g, let h)):
            a == e && b == f && c == g && d == h
        case (.volumeAttributes(let a, let b, let c), .volumeAttributes(let d, let e, let f)): a == d && b == e && c == f
        case (.security(let a), .security(let b)): a == b
        case (.other(let a), .other(let b)): a == b
        default: false
        }
    }

    /// Reads the data of a change, or of the reply to a query. `nil` if it breaks its format.
    public static func parse(_ data: Data, _ level: SMB2InformationLevel) -> SMB2Information? { try? read(data, level) }

    private static func read(_ data: Data, _ level: SMB2InformationLevel) throws -> SMB2Information {
        var reader = ByteReader(data)
        /// A name after its length. A reply without enough room ends inside it.
        func name(_ count: UInt32) throws -> String { try reader.readWideText(min(Int(count), reader.remaining / 2 * 2)) }
        switch (level.type, level.level) {
        case (1, 4): return .basic(try Basic(&reader))
        case (1, 5): return .standard(try Standard(&reader))
        case (1, 10):
            let replaces = try reader.readUInt8() != 0
            try reader.skip(15)
            return .rename(to: try reader.readWideText(Int(try reader.readUInt32LE())), replaces: replaces)
        case (1, 13): return .disposition(deletes: try reader.readUInt8() != 0)
        case (1, 20): return .endOfFile(try reader.readUnsignedLE(8))
        case (1, 18):
            let basic = try Basic(&reader)
            try reader.skip(4)
            let standard = try Standard(&reader)
            try reader.skip(2)
            let number = try reader.readUnsignedLE(8)
            try reader.skip(4)
            let (access, position) = (try reader.readUInt32LE(), try reader.readUnsignedLE(8))
            try reader.skip(8)
            return .all(
                basic, standard, fileNumber: number, access: access, position: position,
                name: try name(try reader.readUInt32LE()))
        case (1, 22):
            return .streams(
                try data.chain { part in
                    let count = Int(try part.readUInt32LE())
                    let size = try part.readUnsignedLE(8)
                    try part.skip(8)
                    return (try part.readWideText(count), size)
                })
        case (2, 1):
            let (created, serial, count) = (try reader.readWindowsTime(), try reader.readUInt32LE(), try reader.readUInt32LE())
            try reader.skip(2)
            return .volume(created: created, serial: serial, label: try name(count))
        case (2, 3), (2, 7):
            let total = try reader.readUnsignedLE(8)
            let available = try reader.readUnsignedLE(8)
            if level.level == 7 { try reader.skip(8) }
            return .volumeSize(
                total: total, available: available, sectorsPerUnit: try reader.readUInt32LE(),
                bytesPerSector: try reader.readUInt32LE())
        case (2, 5):
            let (attributes, maximum) = (try reader.readUInt32LE(), try reader.readUInt32LE())
            return .volumeAttributes(attributes, maximumName: maximum, system: try name(try reader.readUInt32LE()))
        case (3, 0): return .security(try WindowsSecurityDescriptor(data))
        default: return .other(data)
        }
    }
}

extension Data {
    /// Reads entries that each begin with the distance to the next one, or zero.
    fileprivate func chain<T>(_ read: (inout ByteReader) throws -> T) throws -> [T] {
        var (result, rest) = ([T](), self)
        while !rest.isEmpty {
            var reader = ByteReader(rest)
            let next = Int(try reader.readUInt32LE())
            result.append(try read(&reader))
            guard next > 0 else { break }
            guard next >= 8, next < rest.count else { throw DecodingError.invalidLength(next) }
            rest = rest.dropFirst(next)
        }
        return result
    }
}

/// A file in the reply to a directory query (MS-FSCC §2.4.8 and its neighbours).
public struct SMB2DirectoryEntry: Sendable, Equatable {
    public let name: String
    public let shortName: String?
    /// The levels with names only leave these out.
    public let created: Date?
    public let written: Date?
    public let size: UInt64?
    public let attributes: UInt32?
    public let fileNumber: UInt64?
    public var isDirectory: Bool { (attributes ?? 0) & 0x10 != 0 }

    /// Reads the output of a query with that level. `nil` for an unknown one or broken data.
    public static func parse(_ data: Data, level: UInt8) -> [SMB2DirectoryEntry]? {
        guard [1, 2, 3, 12, 37, 38].contains(level) else { return nil }
        return try? data.chain { try SMB2DirectoryEntry(&$0, level) }
    }

    private init(_ reader: inout ByteReader, _ level: UInt8) throws {
        try reader.skip(4)
        if level == 12 {
            name = try reader.readWideText(Int(try reader.readUInt32LE()))
            (shortName, created, written, size, attributes, fileNumber) = (nil, nil, nil, nil, nil, nil)
            return
        }
        created = try reader.readWindowsTime()
        try reader.skip(8)
        written = try reader.readWindowsTime()
        try reader.skip(8)
        size = try reader.readUnsignedLE(8)
        try reader.skip(8)
        attributes = try reader.readUInt32LE()
        let count = Int(try reader.readUInt32LE())
        if level != 1 { try reader.skip(4) }
        if level == 3 || level == 37 {
            let shortCount = Int(try reader.readUInt8())
            try reader.skip(1)
            var field = ByteReader(try reader.readBytes(24))
            shortName = shortCount == 0 ? nil : try field.readWideText(shortCount)
        } else {
            shortName = nil
        }
        if level >= 37 {
            try reader.skip(level == 37 ? 2 : 4)
            fileNumber = try reader.readUnsignedLE(8)
        } else {
            fileNumber = nil
        }
        name = try reader.readWideText(count)
    }
}

/// A change below a watched directory (MS-FSCC §2.7.1).
public struct SMB2Change: Sendable, Equatable {
    public enum Action: UInt32, Sendable, Hashable { case added = 1, removed, modified, renamedFrom, renamedTo }
    public let action: Action
    public let name: String

    public static func parse(_ data: Data) -> [SMB2Change]? {
        try? data.chain { reader in
            let action = try reader.readUInt32LE()
            guard let known = Action(rawValue: action) else {
                throw DecodingError.invalidValue(field: "SMB change action", value: UInt64(action))
            }
            return SMB2Change(action: known, name: try reader.readWideText(Int(try reader.readUInt32LE())))
        }
    }
}

/// The input or output of a control request (MS-FSCC §2.3, MS-SMB2 §2.2.31).
public enum SMB2ControlData: Sendable, Equatable {
    case dfsRequest(maximumVersion: UInt16, path: String)
    case dfsReferral(DFSReferralReply)
    case pipe(DCERPCMessage)
    /// The dialects of a request, or the chosen one of a reply.
    case validateNegotiate(capabilities: UInt32, guid: UUID, securityMode: UInt16, dialects: [UInt16])
    case resumeKey(Data)
    case copyChunks(sourceKey: Data, [(source: UInt64, target: UInt64, length: UInt32)])
    case copied(chunks: UInt32, partial: UInt32, total: UInt32)
    case networkInterfaces([SMB2NetworkInterface])
    case empty
    case other(Data)

    public static func == (left: SMB2ControlData, right: SMB2ControlData) -> Bool {
        switch (left, right) {
        case (.dfsRequest(let a, let b), .dfsRequest(let c, let d)): a == c && b == d
        case (.dfsReferral(let a), .dfsReferral(let b)): a == b
        case (.pipe(let a), .pipe(let b)): a == b
        case (.validateNegotiate(let a, let b, let c, let d), .validateNegotiate(let e, let f, let g, let h)):
            a == e && b == f && c == g && d == h
        case (.resumeKey(let a), .resumeKey(let b)): a == b
        case (.copyChunks(let a, let b), .copyChunks(let c, let d)):
            a == c && b.elementsEqual(d) { $0.source == $1.source && $0.target == $1.target && $0.length == $1.length }
        case (.copied(let a, let b, let c), .copied(let d, let e, let f)): a == d && b == e && c == f
        case (.networkInterfaces(let a), .networkInterfaces(let b)): a == b
        case (.empty, .empty): true
        case (.other(let a), .other(let b)): a == b
        default: false
        }
    }

    /// A short name of a control code in common use.
    public static func name(_ code: UInt32) -> String? {
        [
            0x0006_0194: "dfs-referral", 0x0006_01B0: "dfs-referral-ex", 0x0011_C017: "pipe-transceive",
            0x0011_0018: "pipe-wait", 0x0011_400C: "pipe-peek", 0x0014_0204: "validate-negotiate",
            0x0014_0078: "resume-key", 0x0014_40F2: "copy-chunk", 0x0014_80F2: "copy-chunk-write",
            0x0014_01FC: "network-interfaces", 0x0014_4064: "enumerate-snapshots", 0x0014_01D4: "resiliency",
            0x0009_00A4: "set-reparse-point", 0x0009_00A8: "get-reparse-point", 0x0009_8208: "trim",
        ][code]
    }

    public static func parse(_ data: Data, code: UInt32, isReply: Bool) -> SMB2ControlData? {
        if data.isEmpty { return .empty }
        return try? read(data, name(code), isReply)
    }

    private static func read(_ data: Data, _ name: String?, _ isReply: Bool) throws -> SMB2ControlData {
        var reader = ByteReader(data)
        switch name {
        case "dfs-referral":
            if isReply { return .dfsReferral(try DFSReferralReply(data)) }
            let version = try reader.readUInt16LE()
            let text = try reader.readWideText(reader.remaining / 2 * 2)
            return .dfsRequest(maximumVersion: version, path: String(text.prefix { $0 != "\0" }))
        case "pipe-transceive": return DCERPCMessage.parse(data).map(SMB2ControlData.pipe) ?? .other(data)
        case "validate-negotiate":
            let (capabilities, guid, mode) = (try reader.readUInt32LE(), try reader.readWindowsUUID(), try reader.readUInt16LE())
            let count = isReply ? 1 : try reader.readUInt16LE()
            return .validateNegotiate(
                capabilities: capabilities, guid: guid, securityMode: mode,
                dialects: try readList(count) { _ in try reader.readUInt16LE() })
        case "resume-key" where isReply: return .resumeKey(try reader.readBytes(24))
        case "copy-chunk", "copy-chunk-write":
            if isReply {
                return .copied(chunks: try reader.readUInt32LE(), partial: try reader.readUInt32LE(), total: try reader.readUInt32LE())
            }
            let (key, count) = (try reader.readBytes(24), Int(try reader.readUInt32LE()))
            try reader.skip(4)
            guard count <= reader.remaining / 24 else { throw DecodingError.invalidLength(count) }
            return .copyChunks(
                sourceKey: key,
                try readList(count) { _ in
                    let chunk = (try reader.readUnsignedLE(8), try reader.readUnsignedLE(8), try reader.readUInt32LE())
                    try reader.skip(4)
                    return chunk
                })
        case "network-interfaces" where isReply: return .networkInterfaces(try data.chain { try SMB2NetworkInterface(&$0) })
        default: return .other(data)
        }
    }
}

/// Another address of a server, for more connections (MS-SMB2 §2.2.32.5).
public struct SMB2NetworkInterface: Sendable, Equatable {
    public let index: UInt32
    /// Bit 0 for receive-side scaling and bit 1 for remote memory.
    public let capabilities: UInt32
    public let bitsPerSecond: UInt64
    public let address: String?

    init(_ reader: inout ByteReader) throws {
        (index, capabilities) = (try reader.readUInt32LE(), try reader.readUInt32LE())
        try reader.skip(4)
        bitsPerSecond = try reader.readUnsignedLE(8)
        let family = try reader.readUInt16LE()
        try reader.skip(2)
        switch family {
        case 2: address = IPv4Address(rawValue: try reader.readUInt32()).description
        case 23:
            try reader.skip(4)
            address = IPv6Address(high: try reader.readUInt64(), low: try reader.readUInt64()).description
        default: address = nil
        }
    }
}

/// Where a path of the distributed file system really is (MS-DFSC §2.2.4).
public struct DFSReferralReply: Sendable, Equatable {
    public struct Entry: Sendable, Equatable {
        public let version: UInt16
        /// Whether the target is the root of a name space and not a link in one.
        public let isRoot: Bool
        /// Seconds.
        public let timeToLive: UInt32?
        public let path: String?
        public let alternatePath: String?
        /// The share to use instead.
        public let networkAddress: String
        /// The domain controllers in the reply to a search for one.
        public let expandedNames: [String]
    }
    /// The bytes of the path that the entries stand for.
    public let pathConsumed: UInt16
    public let flags: UInt32
    public let entries: [Entry]

    public static func parse(_ data: Data) -> DFSReferralReply? { try? DFSReferralReply(data) }

    init(_ data: Data) throws {
        var reader = ByteReader(data)
        pathConsumed = try reader.readUInt16LE()
        let count = try reader.readUInt16LE()
        flags = try reader.readUInt32LE()
        var rest = data.dropFirst(8)
        entries = try readList(count) { _ in
            var reader = ByteReader(rest)
            let entry = rest
            func text(_ place: UInt16) throws -> String {
                var reader = ByteReader(entry)
                try reader.skip(Int(place))
                var units = [UInt16]()
                while case let unit = try reader.readUInt16LE(), unit != 0 { units.append(unit) }
                return String(decoding: units, as: UTF16.self)
            }
            let (version, size) = (try reader.readUInt16LE(), Int(try reader.readUInt16LE()))
            let (type, flags) = (try reader.readUInt16LE(), try reader.readUInt16LE())
            guard size >= 8 else { throw DecodingError.invalidLength(size) }
            defer { rest = rest.dropFirst(size) }
            guard size <= rest.count, (1...4).contains(version) else {
                throw DecodingError.invalidValue(field: "DFS referral version", value: UInt64(version))
            }
            if version == 1 {
                return Entry(
                    version: 1, isRoot: type == 1, timeToLive: nil, path: nil, alternatePath: nil,
                    networkAddress: try text(8), expandedNames: [])
            }
            if version == 2 { try reader.skip(4) }
            let life = try reader.readUInt32LE()
            let places = try readList(3) { _ in try reader.readUInt16LE() }
            if version > 2, flags & 2 != 0 {
                // A list of names, one after the other.
                var names = [String]()
                var place = Int(places[2])
                for _ in 0..<places[1] {
                    guard place <= Int(UInt16.max) else { throw DecodingError.invalidLength(place) }
                    names.append(try text(UInt16(place)))
                    place += names.last!.utf16.count * 2 + 2
                }
                return Entry(
                    version: version, isRoot: type == 1, timeToLive: life, path: nil, alternatePath: nil,
                    networkAddress: try text(places[0]), expandedNames: names)
            }
            return Entry(
                version: version, isRoot: type == 1, timeToLive: life, path: try text(places[0]),
                alternatePath: try text(places[1]), networkAddress: try text(places[2]), expandedNames: [])
        }
    }
}
