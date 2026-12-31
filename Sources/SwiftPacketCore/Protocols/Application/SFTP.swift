import Foundation

/// A packet of SFTP (draft-ietf-secsh-filexfer-02, version 3), which the `sftp` subsystem of SSH carries.
public struct SFTPPacket: Sendable, Equatable {
    public struct Attributes: Sendable, Equatable {
        public var size: UInt64?
        public var userID, groupID: UInt32?
        /// The file type and the permissions, as in POSIX.
        public var mode: UInt32?
        /// Seconds since 1970.
        public var accessTime, modificationTime: UInt32?
        public var extensions: [String: Data] = [:]
        public init() {}
    }
    public struct Entry: Sendable, Equatable {
        public let name: String
        /// A line as from `ls -l`.
        public let longName: String
        public let attributes: Attributes
    }
    public enum Status: Sendable, Equatable {
        case ok, endOfFile, noSuchFile, permissionDenied, failure, badMessage, noConnection, connectionLost, unsupported
        case other(UInt32)

        init(_ code: UInt32) {
            let known: [Status] = [
                .ok, .endOfFile, .noSuchFile, .permissionDenied, .failure, .badMessage, .noConnection, .connectionLost,
                .unsupported,
            ]
            self = code < known.count ? known[Int(code)] : .other(code)
        }
    }
    public struct OpenFlags: OptionSet, Sendable, Hashable {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let read = OpenFlags(rawValue: 1)
        public static let write = OpenFlags(rawValue: 2)
        public static let append = OpenFlags(rawValue: 4)
        public static let create = OpenFlags(rawValue: 8)
        public static let truncate = OpenFlags(rawValue: 16)
        public static let exclusive = OpenFlags(rawValue: 32)
    }
    public enum Content: Sendable, Equatable {
        case initialize(version: UInt32, extensions: [String: Data])
        case version(UInt32, extensions: [String: Data])
        case open(path: String, OpenFlags, Attributes)
        case close(handle: Data)
        case read(handle: Data, offset: UInt64, count: UInt32)
        case write(handle: Data, offset: UInt64, Data)
        /// Attributes of a path. A link counts as itself if `followsLinks` is false.
        case status(path: String, followsLinks: Bool)
        case handleStatus(handle: Data)
        case setStatus(path: String, Attributes)
        case setHandleStatus(handle: Data, Attributes)
        case openDirectory(path: String)
        case readDirectory(handle: Data)
        case remove(path: String)
        case makeDirectory(path: String, Attributes)
        case removeDirectory(path: String)
        case realPath(path: String)
        case rename(from: String, to: String)
        case readLink(path: String)
        /// OpenSSH sends the target first, unlike the draft.
        case makeLink(first: String, second: String)
        case result(Status, message: String)
        case handle(Data)
        case data(Data)
        case names([Entry])
        case attributes(Attributes)
        case extended(name: String, Data)
        case extendedReply(Data)
        case other(type: UInt8, Data)
    }

    /// The number that connects an answer to its request. The first packet of each side has none.
    public let id: UInt32?
    public let content: Content
    public let wireLength: Int

    /// Reads one packet at the start of the bytes. Returns nil if it is incomplete.
    public static func parse(_ bytes: Data, maximumLength: Int = 1 << 20) throws -> SFTPPacket? {
        guard bytes.count >= 4 else { return nil }
        var outer = ByteReader(bytes)
        let length = Int(try outer.readUInt32())
        guard 1...maximumLength ~= length else { throw DecodingError.malformed("SFTP packet length \(length)") }
        guard outer.remaining >= length else { return nil }
        var reader = ByteReader(try outer.readBytes(length))
        let type = try reader.readUInt8()
        func extensions() throws -> [String: Data] {
            var result: [String: Data] = [:]
            while reader.remaining > 0 { result[try reader.readText32()] = try reader.readVector32() }
            return result
        }
        if type == 1 || type == 2 {
            let version = try reader.readUInt32()
            let list = try extensions()
            return SFTPPacket(
                id: nil,
                content: type == 1 ? .initialize(version: version, extensions: list) : .version(version, extensions: list),
                wireLength: length + 4)
        }
        let id = try reader.readUInt32()
        return SFTPPacket(id: id, content: try content(type, &reader), wireLength: length + 4)
    }

    private static func content(_ type: UInt8, _ reader: inout ByteReader) throws -> Content {
        switch type {
        case 3:
            let (path, flags) = (try reader.readText32(), OpenFlags(rawValue: try reader.readUInt32()))
            return .open(path: path, flags, try attributes(&reader))
        case 4: return .close(handle: try reader.readVector32())
        case 5:
            return .read(
                handle: try reader.readVector32(), offset: try reader.readUInt64(), count: try reader.readUInt32())
        case 6:
            return .write(handle: try reader.readVector32(), offset: try reader.readUInt64(), try reader.readVector32())
        case 7: return .status(path: try reader.readText32(), followsLinks: false)
        case 8: return .handleStatus(handle: try reader.readVector32())
        case 9:
            let path = try reader.readText32()
            return .setStatus(path: path, try attributes(&reader))
        case 10:
            let handle = try reader.readVector32()
            return .setHandleStatus(handle: handle, try attributes(&reader))
        case 11: return .openDirectory(path: try reader.readText32())
        case 12: return .readDirectory(handle: try reader.readVector32())
        case 13: return .remove(path: try reader.readText32())
        case 14:
            let path = try reader.readText32()
            return .makeDirectory(path: path, try attributes(&reader))
        case 15: return .removeDirectory(path: try reader.readText32())
        case 16: return .realPath(path: try reader.readText32())
        case 17: return .status(path: try reader.readText32(), followsLinks: true)
        case 18: return .rename(from: try reader.readText32(), to: try reader.readText32())
        case 19: return .readLink(path: try reader.readText32())
        case 20: return .makeLink(first: try reader.readText32(), second: try reader.readText32())
        case 101:
            let status = Status(try reader.readUInt32())
            // Versions before 3 have no message.
            return .result(status, message: reader.remaining > 0 ? try reader.readText32() : "")
        case 102: return .handle(try reader.readVector32())
        case 103: return .data(try reader.readVector32())
        case 104:
            let count = Int(try reader.readUInt32())
            guard count <= reader.remaining / 12 else { throw DecodingError.malformed("SFTP name count \(count)") }
            return .names(
                try readList(count) { _ in
                    Entry(
                        name: try reader.readText32(), longName: try reader.readText32(),
                        attributes: try attributes(&reader))
                })
        case 105: return .attributes(try attributes(&reader))
        case 200: return .extended(name: try reader.readText32(), reader.readRemaining())
        case 201: return .extendedReply(reader.readRemaining())
        default: return .other(type: type, reader.readRemaining())
        }
    }

    private static func attributes(_ reader: inout ByteReader) throws -> Attributes {
        var result = Attributes()
        let flags = try reader.readUInt32()
        if flags & 1 != 0 { result.size = try reader.readUInt64() }
        if flags & 2 != 0 { (result.userID, result.groupID) = (try reader.readUInt32(), try reader.readUInt32()) }
        if flags & 4 != 0 { result.mode = try reader.readUInt32() }
        if flags & 8 != 0 {
            (result.accessTime, result.modificationTime) = (try reader.readUInt32(), try reader.readUInt32())
        }
        if flags & 0x8000_0000 != 0 {
            let count = Int(try reader.readUInt32())
            guard count <= reader.remaining / 8 else { throw DecodingError.malformed("SFTP attribute count \(count)") }
            for _ in 0..<count { result.extensions[try reader.readText32()] = try reader.readVector32() }
        }
        return result
    }
}

/// A line of the old `scp` protocol, which runs over the input and output of a command.
public enum SCPMessage: Sendable, Equatable {
    case ok
    case warning(String)
    case fatal(String)
    /// The bytes of the file follow, and then a zero.
    case file(mode: UInt16, size: UInt64, name: String)
    case directory(mode: UInt16, name: String)
    case endDirectory
    case times(modification: UInt64, access: UInt64)

    /// Reads one message at the start of the bytes. Returns nil if it is incomplete.
    public static func parse(_ bytes: Data) throws -> (message: SCPMessage, wireLength: Int)? {
        guard let first = bytes.first else { return nil }
        if first == 0 { return (.ok, 1) }
        guard let end = bytes.firstIndex(of: 10) else {
            guard bytes.count <= 4096 else { throw DecodingError.malformed("SCP line is too long") }
            return nil
        }
        let line = String(decoding: bytes[bytes.startIndex..<end].dropFirst(), as: UTF8.self)
        let length = end - bytes.startIndex + 1
        let parts = line.split(separator: " ", maxSplits: 2).map(String.init)
        switch first {
        case 1: return (.warning(line), length)
        case 2: return (.fatal(line), length)
        case UInt8(ascii: "E"): return (.endDirectory, length)
        case UInt8(ascii: "C"), UInt8(ascii: "D"):
            guard parts.count == 3, let mode = UInt16(parts[0], radix: 8), let size = UInt64(parts[1]) else { break }
            return (
                first == UInt8(ascii: "C")
                    ? .file(mode: mode, size: size, name: parts[2]) : .directory(mode: mode, name: parts[2]), length
            )
        case UInt8(ascii: "T"):
            let numbers = line.split(separator: " ").map { UInt64($0) }
            guard numbers.count == 4, let modification = numbers[0], let access = numbers[2] else { break }
            return (.times(modification: modification, access: access), length)
        default: break
        }
        throw DecodingError.malformed("SCP message \(first)")
    }
}
