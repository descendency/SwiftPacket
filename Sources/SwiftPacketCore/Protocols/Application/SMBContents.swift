import Foundation

/// Every field of an SMB 2 or 3 request or reply (MS-SMB2 §2.2). See ``SMB2Message/contents``.
public enum SMB2Contents: Sendable, Equatable {
    case negotiate(SMB2Negotiate)
    case negotiateReply(SMB2NegotiateReply)
    /// The token is that of ``SPNEGOToken`` or ``NTLMMessage``.
    case sessionSetup(token: Data, previousSessionID: UInt64, bindsChannel: Bool)
    case sessionSetupReply(token: Data, SMB2SessionFlags)
    case treeConnect(path: String)
    case treeConnectReply(SMB2Share)
    case create(SMB2Create)
    case createReply(SMB2CreateReply)
    case close(SMB2FileID)
    /// The attributes are zero unless the client asked for them.
    case closeReply(size: UInt64, attributes: UInt32)
    case flush(SMB2FileID)
    case read(SMB2FileID, offset: UInt64, length: UInt32)
    case readReply(Data)
    case write(SMB2FileID, offset: UInt64, Data)
    case writeReply(count: UInt32)
    case lock(SMB2FileID, [SMB2Lock])
    case control(SMB2FileID, code: UInt32, input: Data)
    case controlReply(SMB2FileID, code: UInt32, output: Data)
    case queryDirectory(SMB2FileID, level: UInt8, pattern: String)
    case changeNotify(SMB2FileID, isRecursive: Bool, filter: UInt32)
    case queryInfo(SMB2FileID, SMB2InformationLevel, additional: UInt32, input: Data)
    case setInfo(SMB2FileID, SMB2InformationLevel, additional: UInt32, Data)
    /// What a query, a directory listing or a notification returns. Its format is that of the request:
    /// see ``SMB2Information``, ``SMB2DirectoryEntry`` and ``SMB2Change``.
    case output(Data)
    case oplockBreak(SMB2FileID, SMB2Oplock)
    case leaseBreak(key: Data, state: SMB2LeaseState)
    /// A message whose body holds nothing.
    case empty
    /// The answer of a request that failed or that waits. The data belongs to the status.
    case failure(Data)
}

public struct SMB2FileID: Sendable, Hashable {
    public let persistent: UInt64
    public let volatile: UInt64
    /// Stands for the file that the request before this one in the same packet opened.
    public var isPrevious: Bool { persistent == .max && volatile == .max }
}

public struct SMB2Negotiate: Sendable, Equatable {
    public let dialects: [UInt16]
    public let securityMode: UInt16
    public let capabilities: UInt32
    public let clientGUID: UUID
    public let contexts: [SMB2NegotiateContext]
}

public struct SMB2NegotiateReply: Sendable, Equatable {
    public let dialect: UInt16
    public let securityMode: UInt16
    public let capabilities: UInt32
    public let serverGUID: UUID
    public let maximumTransaction: UInt32
    public let maximumRead: UInt32
    public let maximumWrite: UInt32
    public let time: Date?
    public let token: Data
    public let contexts: [SMB2NegotiateContext]
}

/// A feature that SMB 3.1.1 negotiates (MS-SMB2 §2.2.3.1). A request lists what it offers, and a reply
/// what the server chose.
public enum SMB2NegotiateContext: Sendable, Equatable {
    case preauthentication(hashes: [UInt16], salt: Data)
    case encryption([UInt16])
    case compression(algorithms: [UInt16], chains: Bool)
    case serverName(String)
    case transport(flags: UInt32)
    case remoteMemory([UInt16])
    case signing([UInt16])
    case other(type: UInt16, Data)

    static func list(_ reader: ByteReader, _ count: Int) throws -> [SMB2NegotiateContext] {
        var reader = reader
        return try readList(count) { index in
            if index > 0 { try reader.skip((8 - reader.bytesRead % 8) % 8) }
            let (type, length) = (try reader.readUInt16LE(), Int(try reader.readUInt16LE()))
            try reader.skip(4)
            return try parse(type, try reader.readBytes(length))
        }
    }

    private static func parse(_ type: UInt16, _ data: Data) throws -> SMB2NegotiateContext {
        var reader = ByteReader(data)
        func numbers(_ count: UInt16) throws -> [UInt16] { try readList(count) { _ in try reader.readUInt16LE() } }
        switch type {
        case 1:
            let (count, size) = (try reader.readUInt16LE(), Int(try reader.readUInt16LE()))
            return .preauthentication(hashes: try numbers(count), salt: try reader.readBytes(size))
        case 2: return .encryption(try numbers(try reader.readUInt16LE()))
        case 3:
            let count = try reader.readUInt16LE()
            try reader.skip(2)
            let chains = try reader.readUInt32LE() & 1 != 0
            return .compression(algorithms: try numbers(count), chains: chains)
        case 5: return .serverName(try reader.readWideText(data.count))
        case 6: return .transport(flags: try reader.readUInt32LE())
        case 7:
            let count = try reader.readUInt16LE()
            try reader.skip(6)
            return .remoteMemory(try numbers(count))
        case 8: return .signing(try numbers(try reader.readUInt16LE()))
        default: return .other(type: type, data)
        }
    }
}

public struct SMB2SessionFlags: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public static let guest = SMB2SessionFlags(rawValue: 1)
    public static let anonymous = SMB2SessionFlags(rawValue: 2)
    /// All later messages of the session are encrypted.
    public static let encrypts = SMB2SessionFlags(rawValue: 4)
}

public struct SMB2Share: Sendable, Equatable {
    public enum Kind: UInt8, Sendable, Hashable { case disk = 1, pipe, printer }
    public let kind: Kind
    public let flags: UInt32
    public let capabilities: UInt32
    public let maximalAccess: UInt32
    public var encrypts: Bool { flags & 0x8000 != 0 }
}

public enum SMB2Oplock: UInt8, Sendable, Hashable { case none = 0, levelTwo = 1, exclusive = 8, batch = 9, lease = 0xFF }

public struct SMB2LeaseState: OptionSet, Sendable, Hashable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    public static let read = SMB2LeaseState(rawValue: 1)
    public static let handle = SMB2LeaseState(rawValue: 2)
    public static let write = SMB2LeaseState(rawValue: 4)
}

public struct SMB2Create: Sendable, Equatable {
    public enum Disposition: UInt32, Sendable, Hashable { case supersede, open, create, openOrCreate, overwrite, overwriteOrCreate }
    /// The path below the share. It is empty for the share's root.
    public let name: String
    public let oplock: SMB2Oplock
    public let access: UInt32
    public let attributes: UInt32
    public let sharing: UInt32
    public let disposition: Disposition
    public let options: UInt32
    public let contexts: [SMB2CreateContext]
    public var isDirectory: Bool { options & 1 != 0 }
    public var deletesOnClose: Bool { options & 0x1000 != 0 }
}

public struct SMB2CreateReply: Sendable, Equatable {
    public enum Action: UInt32, Sendable, Hashable { case superseded, opened, created, overwritten }
    public let file: SMB2FileID
    public let oplock: SMB2Oplock
    public let action: Action
    public let created: Date?
    public let accessed: Date?
    public let written: Date?
    public let changed: Date?
    public let allocated: UInt64
    public let size: UInt64
    public let attributes: UInt32
    public let contexts: [SMB2CreateContext]
}

/// An addition to the opening of a file (MS-SMB2 §2.2.13.2).
public enum SMB2CreateContext: Sendable, Equatable {
    case lease(key: Data, state: SMB2LeaseState, parentKey: Data?, epoch: UInt16?)
    /// The wish, or in a reply the promise, that the file stays open if the connection breaks.
    case durableHandle
    /// The same of SMB 3, for a time in milliseconds.
    case durableHandleV2(timeout: UInt32, isPersistent: Bool, guid: UUID?)
    case reconnect(SMB2FileID)
    /// The reply has a status and the rights of the user.
    case maximalAccess(status: UInt32?, access: UInt32?)
    /// The time of the older version that the client wants to see.
    case previousVersion(Date?)
    case allocationSize(UInt64)
    case securityDescriptor(WindowsSecurityDescriptor)
    case fileID(Data)
    case other(name: String, Data)

    static func list(_ data: Data, isReply: Bool) throws -> [SMB2CreateContext] {
        var (result, rest) = ([SMB2CreateContext](), data)
        while !rest.isEmpty {
            var reader = ByteReader(rest)
            let next = Int(try reader.readUInt32LE())
            let (nameStart, nameSize) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
            try reader.skip(2)
            let (start, size) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt32LE()))
            let name = String(decoding: try rest.piece(nameStart, nameSize), as: UTF8.self)
            result.append(try parse(name, size == 0 ? Data() : try rest.piece(start, size), isReply))
            guard next > 0 else { break }
            guard next >= 16, next < rest.count else { throw DecodingError.invalidLength(next) }
            rest = rest.dropFirst(next)
        }
        return result
    }

    private static func parse(_ name: String, _ data: Data, _ isReply: Bool) throws -> SMB2CreateContext {
        var reader = ByteReader(data)
        switch name {
        case "RqLs":
            let (key, state) = (try reader.readBytes(16), SMB2LeaseState(rawValue: try reader.readUInt32LE()))
            guard data.count >= 52 else { return .lease(key: key, state: state, parentKey: nil, epoch: nil) }
            let hasParent = try reader.readUInt32LE() & 4 != 0
            try reader.skip(8)
            let parent = try reader.readBytes(16)
            return .lease(key: key, state: state, parentKey: hasParent ? parent : nil, epoch: try reader.readUInt16LE())
        case "DHnQ": return .durableHandle
        case "DH2Q":
            let (timeout, flags) = (try reader.readUInt32LE(), try reader.readUInt32LE())
            if isReply { return .durableHandleV2(timeout: timeout, isPersistent: flags & 2 != 0, guid: nil) }
            try reader.skip(8)
            return .durableHandleV2(timeout: timeout, isPersistent: flags & 2 != 0, guid: try reader.readWindowsUUID())
        case "DHnC", "DH2C": return .reconnect(try reader.readFileID())
        case "MxAc":
            return isReply
                ? .maximalAccess(status: try reader.readUInt32LE(), access: try reader.readUInt32LE())
                : .maximalAccess(status: nil, access: nil)
        case "TWrp": return .previousVersion(try reader.readWindowsTime())
        case "AlSi": return .allocationSize(try reader.readUnsignedLE(8))
        case "SecD": return .securityDescriptor(try WindowsSecurityDescriptor(data))
        case "QFid" where isReply: return .fileID(data)
        default: return .other(name: name, data)
        }
    }
}

public struct SMB2Lock: Sendable, Equatable {
    public enum Kind: UInt32, Sendable, Hashable { case shared = 1, exclusive = 2, unlock = 4 }
    public let offset: UInt64
    public let length: UInt64
    public let kind: Kind
    /// The server answers at once instead of waiting for others.
    public let failsImmediately: Bool
}

extension Data {
    /// The bytes at a place that a message gives, counted from its start.
    func piece(_ start: Int, _ count: Int) throws -> Data {
        guard start >= 0, count >= 0, start <= self.count, count <= self.count - start else {
            throw DecodingError.insufficientBytes(needed: count, available: Swift.max(0, self.count - start))
        }
        return self[(startIndex + start)..<(startIndex + start + count)]
    }
}

extension ByteReader {
    mutating func readFileID() throws -> SMB2FileID {
        SMB2FileID(persistent: try readUnsignedLE(8), volatile: try readUnsignedLE(8))
    }
}

extension SMB2Message {
    /// Every field of the body, or `nil` if it breaks its format.
    public var contents: SMB2Contents? { try? readContents() }

    /// The messages of one packet, in which a client may chain several.
    public static func parseAll(_ data: Data) -> [SMB2Message] {
        var (result, rest) = ([SMB2Message](), data)
        if !data.starts(with: magic) {
            guard let unframed = unframeNetBIOS(data) else { return [] }
            rest = unframed.payload
        }
        while let message = parse(rest) {
            result.append(message)
            guard message.nextCommandOffset >= 64, Int(message.nextCommandOffset) < rest.count else { break }
            rest = rest.dropFirst(Int(message.nextCommandOffset))
        }
        return result
    }

    private func readContents() throws -> SMB2Contents {
        guard let command else { throw DecodingError.malformed("An unknown SMB command") }
        var reader = ByteReader(bytes.dropFirst(64))
        let size = try reader.readUInt16LE()
        // These two statuses come with a normal answer.
        if isResponse, status != 0, status != 0xC000_0016, status != 0x8000_0005, size == 9 {
            try reader.skip(2)
            let count = Int(try reader.readUInt32LE())
            return .failure(try reader.readBytes(count))
        }
        return isResponse ? try reply(command, size, &reader) : try request(command, size, &reader)
    }

    private func request(_ command: SMB2Command, _ size: UInt16, _ reader: inout ByteReader) throws -> SMB2Contents {
        switch command {
        case .negotiate:
            let (count, mode) = (Int(try reader.readUInt16LE()), try reader.readUInt16LE())
            try reader.skip(2)
            let (capabilities, guid) = (try reader.readUInt32LE(), try reader.readWindowsUUID())
            let (place, contexts) = (Int(try reader.readUInt32LE()), Int(try reader.readUInt16LE()))
            try reader.skip(2)
            let dialects = try readList(count) { _ in try reader.readUInt16LE() }
            // Older dialects have a time in the place of the contexts.
            let hasContexts = dialects.contains(0x0311) && contexts > 0
            return .negotiate(
                SMB2Negotiate(
                    dialects: dialects, securityMode: mode, capabilities: capabilities, clientGUID: guid,
                    contexts: hasContexts
                        ? try SMB2NegotiateContext.list(ByteReader(try bytes.piece(place, bytes.count - place)), contexts) : []))
        case .sessionSetup:
            let flags = try reader.readUInt8()
            try reader.skip(9)
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
            return .sessionSetup(
                token: try bytes.piece(place, count), previousSessionID: try reader.readUnsignedLE(8),
                bindsChannel: flags & 1 != 0)
        case .treeConnect:
            try reader.skip(2)
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
            return .treeConnect(path: try text(place, count))
        case .create: return .create(try create(&reader))
        case .close, .flush:
            try reader.skip(6)
            let file = try reader.readFileID()
            return command == .close ? .close(file) : .flush(file)
        case .read:
            try reader.skip(2)
            let (length, offset) = (try reader.readUInt32LE(), try reader.readUnsignedLE(8))
            return .read(try reader.readFileID(), offset: offset, length: length)
        case .write:
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt32LE()))
            let offset = try reader.readUnsignedLE(8)
            return .write(try reader.readFileID(), offset: offset, try bytes.piece(place, count))
        case .lock:
            let count = try reader.readUInt16LE()
            try reader.skip(4)
            let file = try reader.readFileID()
            return .lock(
                file,
                try readList(count) { _ in
                    let (offset, length) = (try reader.readUnsignedLE(8), try reader.readUnsignedLE(8))
                    let flags = try reader.readUInt32LE()
                    try reader.skip(4)
                    guard let kind = SMB2Lock.Kind(rawValue: flags & 7) else {
                        throw DecodingError.invalidValue(field: "SMB lock flags", value: UInt64(flags))
                    }
                    return SMB2Lock(offset: offset, length: length, kind: kind, failsImmediately: flags & 0x10 != 0)
                })
        case .ioctl:
            try reader.skip(2)
            let (code, file) = (try reader.readUInt32LE(), try reader.readFileID())
            let (place, count) = (Int(try reader.readUInt32LE()), Int(try reader.readUInt32LE()))
            return .control(file, code: code, input: count == 0 ? Data() : try bytes.piece(place, count))
        case .queryDirectory:
            let level = try reader.readUInt8()
            try reader.skip(5)
            let file = try reader.readFileID()
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
            return .queryDirectory(file, level: level, pattern: count == 0 ? "" : try text(place, count))
        case .changeNotify:
            let flags = try reader.readUInt16LE()
            try reader.skip(4)
            let file = try reader.readFileID()
            return .changeNotify(file, isRecursive: flags & 1 != 0, filter: try reader.readUInt32LE())
        case .queryInfo:
            let level = SMB2InformationLevel(type: try reader.readUInt8(), level: try reader.readUInt8())
            try reader.skip(4)
            let place = Int(try reader.readUInt16LE())
            try reader.skip(2)
            let (count, additional) = (Int(try reader.readUInt32LE()), try reader.readUInt32LE())
            try reader.skip(4)
            return .queryInfo(
                try reader.readFileID(), level, additional: additional, input: count == 0 ? Data() : try bytes.piece(place, count))
        case .setInfo:
            let level = SMB2InformationLevel(type: try reader.readUInt8(), level: try reader.readUInt8())
            let (count, place) = (Int(try reader.readUInt32LE()), Int(try reader.readUInt16LE()))
            try reader.skip(2)
            let additional = try reader.readUInt32LE()
            return .setInfo(try reader.readFileID(), level, additional: additional, try bytes.piece(place, count))
        case .oplockBreak: return try oplockBreak(size, &reader)
        case .logoff, .treeDisconnect, .cancel, .echo: return .empty
        }
    }

    private func reply(_ command: SMB2Command, _ size: UInt16, _ reader: inout ByteReader) throws -> SMB2Contents {
        switch command {
        case .negotiate:
            let (mode, dialect, contexts) = (try reader.readUInt16LE(), try reader.readUInt16LE(), Int(try reader.readUInt16LE()))
            let (guid, capabilities) = (try reader.readWindowsUUID(), try reader.readUInt32LE())
            let sizes = try readList(3) { _ in try reader.readUInt32LE() }
            let time = try reader.readWindowsTime()
            try reader.skip(8)
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
            let start = Int(try reader.readUInt32LE())
            return .negotiateReply(
                SMB2NegotiateReply(
                    dialect: dialect, securityMode: mode, capabilities: capabilities, serverGUID: guid,
                    maximumTransaction: sizes[0], maximumRead: sizes[1], maximumWrite: sizes[2], time: time,
                    token: try bytes.piece(place, count),
                    contexts: dialect == 0x0311 && contexts > 0
                        ? try SMB2NegotiateContext.list(ByteReader(try bytes.piece(start, bytes.count - start)), contexts) : []))
        case .sessionSetup:
            let flags = SMB2SessionFlags(rawValue: try reader.readUInt16LE())
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
            return .sessionSetupReply(token: count == 0 ? Data() : try bytes.piece(place, count), flags)
        case .treeConnect:
            let type = try reader.readUInt8()
            try reader.skip(1)
            guard let kind = SMB2Share.Kind(rawValue: type) else {
                throw DecodingError.invalidValue(field: "SMB share type", value: UInt64(type))
            }
            return .treeConnectReply(
                SMB2Share(
                    kind: kind, flags: try reader.readUInt32LE(), capabilities: try reader.readUInt32LE(),
                    maximalAccess: try reader.readUInt32LE()))
        case .create: return .createReply(try createReply(&reader))
        case .close:
            try reader.skip(46)
            return .closeReply(size: try reader.readUnsignedLE(8), attributes: try reader.readUInt32LE())
        case .read:
            let place = Int(try reader.readUInt8())
            try reader.skip(1)
            return .readReply(try bytes.piece(place, Int(try reader.readUInt32LE())))
        case .write:
            try reader.skip(2)
            return .writeReply(count: try reader.readUInt32LE())
        case .ioctl:
            try reader.skip(2)
            let (code, file) = (try reader.readUInt32LE(), try reader.readFileID())
            try reader.skip(8)
            let (place, count) = (Int(try reader.readUInt32LE()), Int(try reader.readUInt32LE()))
            return .controlReply(file, code: code, output: count == 0 ? Data() : try bytes.piece(place, count))
        case .queryDirectory, .changeNotify, .queryInfo:
            let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt32LE()))
            return .output(count == 0 ? Data() : try bytes.piece(place, count))
        case .oplockBreak: return try oplockBreak(size, &reader)
        case .flush, .lock, .setInfo, .logoff, .treeDisconnect, .cancel, .echo: return .empty
        }
    }

    private func text(_ place: Int, _ count: Int) throws -> String {
        var reader = ByteReader(try bytes.piece(place, count))
        return try reader.readWideText(count)
    }

    /// All its forms have the new level or state and then the file or lease.
    private func oplockBreak(_ size: UInt16, _ reader: inout ByteReader) throws -> SMB2Contents {
        if size == 24 {
            let oplock = try level(try reader.readUInt8())
            try reader.skip(5)
            return .oplockBreak(try reader.readFileID(), oplock)
        }
        guard size == 44 || size == 36 else { throw DecodingError.invalidLength(Int(size)) }
        try reader.skip(6)
        let key = try reader.readBytes(16)
        // The notice of the server has the old state first.
        if size == 44 { try reader.skip(4) }
        return .leaseBreak(key: key, state: SMB2LeaseState(rawValue: try reader.readUInt32LE()))
    }

    private func level(_ value: UInt8) throws -> SMB2Oplock {
        guard let oplock = SMB2Oplock(rawValue: value) else {
            throw DecodingError.invalidValue(field: "SMB oplock", value: UInt64(value))
        }
        return oplock
    }

    private func create(_ reader: inout ByteReader) throws -> SMB2Create {
        try reader.skip(1)
        let oplock = try level(try reader.readUInt8())
        try reader.skip(20)
        let (access, attributes, sharing) = (try reader.readUInt32LE(), try reader.readUInt32LE(), try reader.readUInt32LE())
        let (rawDisposition, options) = (try reader.readUInt32LE(), try reader.readUInt32LE())
        guard let disposition = SMB2Create.Disposition(rawValue: rawDisposition) else {
            throw DecodingError.invalidValue(field: "SMB create disposition", value: UInt64(rawDisposition))
        }
        let (place, count) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
        let (start, size) = (Int(try reader.readUInt32LE()), Int(try reader.readUInt32LE()))
        return SMB2Create(
            name: count == 0 ? "" : try text(place, count), oplock: oplock, access: access, attributes: attributes,
            sharing: sharing, disposition: disposition, options: options,
            contexts: size == 0 ? [] : try SMB2CreateContext.list(try bytes.piece(start, size), isReply: false))
    }

    private func createReply(_ reader: inout ByteReader) throws -> SMB2CreateReply {
        let oplock = try level(try reader.readUInt8())
        try reader.skip(1)
        let rawAction = try reader.readUInt32LE()
        guard let action = SMB2CreateReply.Action(rawValue: rawAction) else {
            throw DecodingError.invalidValue(field: "SMB create action", value: UInt64(rawAction))
        }
        let times = try readList(4) { _ in try reader.readWindowsTime() }
        let (allocated, fileSize) = (try reader.readUnsignedLE(8), try reader.readUnsignedLE(8))
        let attributes = try reader.readUInt32LE()
        try reader.skip(4)
        let file = try reader.readFileID()
        let (start, size) = (Int(try reader.readUInt32LE()), Int(try reader.readUInt32LE()))
        return SMB2CreateReply(
            file: file, oplock: oplock, action: action, created: times[0], accessed: times[1], written: times[2],
            changed: times[3], allocated: allocated, size: fileSize, attributes: attributes,
            contexts: size == 0 ? [] : try SMB2CreateContext.list(try bytes.piece(start, size), isReply: true))
    }
}

/// The first message of a client that also speaks SMB 1, with the dialects that it knows (MS-CIFS §2.2.4.52).
public struct SMB1Negotiate: Sendable, Equatable {
    public let dialects: [String]

    /// Reads a message with or without the four bytes of its length.
    public static func parse(_ data: Data) -> SMB1Negotiate? {
        let mark: [UInt8] = [0xFF, 0x53, 0x4D, 0x42, 0x72]
        var reader = ByteReader(data.first == 0 ? data.dropFirst(4) : data)
        guard let start = try? reader.readBytes(5), start.elementsEqual(mark) else { return nil }
        do {
            try reader.skip(27)
            try reader.skip(2 * Int(try reader.readUInt8()))
            var names = ByteReader(try reader.readBytes(Int(try reader.readUInt16LE())))
            var dialects = [String]()
            while !names.isAtEnd {
                guard try names.readUInt8() == 2 else { return nil }
                dialects.append(try names.readZeroTerminatedText())
            }
            return SMB1Negotiate(dialects: dialects)
        } catch {
            return nil
        }
    }
}
