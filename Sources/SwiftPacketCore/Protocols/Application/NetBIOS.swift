import Foundation

// MARK: - NetBIOS over TCP and UDP (RFC 1001 and RFC 1002)

/// A name of NetBIOS: up to 15 characters, and a byte that tells what it is the name of.
public struct NetBIOSName: Sendable, Hashable, CustomStringConvertible {
    public let name: String
    /// 0x00 a workstation or domain, 0x20 a file server, 0x1B, 0x1C, 0x1D and 0x1E roles in a domain.
    public let suffix: UInt8
    /// The labels behind the name, which most networks do not use.
    public let scope: String

    public init(name: String, suffix: UInt8, scope: String = "") { (self.name, self.suffix, self.scope) = (name, suffix, scope) }

    /// Reads a name of DNS whose first label has two letters from A to P for each byte.
    public init?(encoded text: String) {
        let parts = text.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        let letters = Array((parts.first ?? "").utf8)
        guard letters.count == 32, letters.allSatisfy({ (0x41...0x50).contains($0) }) else { return nil }
        let bytes = stride(from: 0, to: 32, by: 2).map { (letters[$0] - 0x41) << 4 | (letters[$0 + 1] - 0x41) }
        self.init(bytes: bytes[...], scope: parts.count > 1 ? String(parts[1]) : "")
    }

    /// Reads 16 bytes, of which the last is the suffix.
    init(bytes: ArraySlice<UInt8>, scope: String = "") {
        let name = bytes.dropLast()
        // Spaces fill the name up, and zeros do so for the name `*`.
        let end = name.lastIndex { $0 != 0x20 && $0 != 0 }.map { $0 + 1 } ?? name.startIndex
        // Names of Microsoft's browser begin and end with bytes that are not text.
        let text = name[name.startIndex..<end].map { $0 < 0x20 ? "\\x0\(String($0, radix: 16))" : String(decoding: [$0], as: UTF8.self) }
        let isASCII = name.allSatisfy { $0 < 0x80 }
        self.init(
            name: isASCII ? text.joined() : String(name[name.startIndex..<end].map { Character(UnicodeScalar($0)) }),
            suffix: bytes.last ?? 0, scope: scope)
    }

    /// `FILES<20>`.
    public var description: String {
        "\(name)<\(suffix < 16 ? "0" : "")\(String(suffix, radix: 16))>" + (scope.isEmpty ? "" : ".\(scope)")
    }

    /// What a name with this suffix stands for, `nil` for an uncommon one.
    public var service: String? {
        switch suffix {
        case 0x00: "workstation"
        case 0x01: "master browser"
        case 0x03: "messenger"
        case 0x1B: "domain master browser"
        case 0x1C: "domain controllers"
        case 0x1D: "local master browser"
        case 0x1E: "browser elections"
        case 0x1F: "NetDDE"
        case 0x20: "file server"
        default: nil
        }
    }
}

extension ByteReader {
    /// A name with its labels in full.
    fileprivate mutating func readNetBIOSName() throws -> NetBIOSName {
        var labels: [String] = []
        var total = 0
        while true {
            let count = Int(try readUInt8())
            if count == 0 { break }
            total += count + 1
            guard count < 64, total < 256 else { throw DecodingError.invalidValue(field: "NetBIOS name length", value: UInt64(count)) }
            labels.append(String(decoding: try readBytes(count), as: UTF8.self))
        }
        guard let name = NetBIOSName(encoded: labels.joined(separator: ".")) else {
            throw DecodingError.invalidValue(field: "NetBIOS name", value: UInt64(labels.count))
        }
        return name
    }
}

// MARK: Name service

/// What a record of the name service holds. Its messages have the form of DNS, so ``DNS`` reads them.
public enum NetBIOSRecord: Sendable, Hashable {
    public struct Address: Sendable, Hashable {
        public let isGroup: Bool
        /// B, P, M or H, for how the host looks for names.
        public let nodeType: String
        public let address: IPv4Address
    }
    public struct Entry: Sendable, Hashable {
        public let name: NetBIOSName
        public let isGroup: Bool
    }

    /// The addresses of a name.
    case addresses([Address])
    /// All names of a host, and its hardware address.
    case status([Entry], hardware: MACAddress?)

    /// Reads the data of a record of type 32 or 33, and returns `nil` for others.
    public init?(_ record: DNSResourceRecord) {
        var reader = ByteReader(record.rdata)
        switch record.type {
        case 32:
            var addresses: [Address] = []
            while let flags = try? reader.readUInt16(), let address = try? reader.readUInt32() {
                addresses.append(
                    Address(isGroup: flags & 0x8000 != 0, nodeType: ["B", "P", "M", "H"][Int(flags >> 13 & 3)], address: IPv4Address(rawValue: address)))
            }
            self = .addresses(addresses)
        case 33:
            guard let count = try? reader.readUInt8() else { return nil }
            let entries = try? readList(count) { _ in
                let name = NetBIOSName(bytes: [UInt8](try reader.readBytes(16))[...])
                return Entry(name: name, isGroup: try reader.readUInt16() & 0x8000 != 0)
            }
            guard let entries else { return nil }
            self = .status(entries, hardware: (try? reader.readBytes(6)).flatMap { MACAddress($0) })
        default: return nil
        }
    }

    /// The name of an operation in RFC 1002, for the field that DNS calls opcode.
    public static func operation(_ opcode: UInt8) -> String {
        [0: "query", 5: "registration", 6: "release", 7: "wack", 8: "refresh", 9: "refresh", 15: "multi-homed-registration"][opcode]
            ?? "operation-\(opcode)"
    }
}

// MARK: Datagram service

/// A message of the datagram service, UDP port 138.
public struct NetBIOSDatagram: Sendable, Hashable {
    public enum Kind: UInt8, Sendable, Hashable {
        case directUnique = 0x10
        case directGroup = 0x11
        case broadcast = 0x12
        case error = 0x13
        case query = 0x14
        case positiveReply = 0x15
        case negativeReply = 0x16
    }

    public let kind: Kind
    public let id: UInt16
    public let sourceAddress: IPv4Address
    public let sourcePort: UInt16
    /// Nil for errors, and for the messages that ask for a name.
    public let source: NetBIOSName?
    /// Nil for an error.
    public let destination: NetBIOSName?
    /// The code of an error.
    public let errorCode: UInt8?
    /// What the datagram carries, if it is the first or only part.
    public let content: Data

    public static func parse(_ data: Data) -> NetBIOSDatagram? {
        try? NetBIOSDatagram(data)
    }

    private init(_ data: Data) throws {
        var reader = ByteReader(data)
        let type = try reader.readUInt8()
        guard let kind = Kind(rawValue: type) else { throw DecodingError.invalidValue(field: "NetBIOS datagram type", value: UInt64(type)) }
        self.kind = kind
        _ = try reader.readUInt8()
        id = try reader.readUInt16()
        sourceAddress = IPv4Address(rawValue: try reader.readUInt32())
        sourcePort = try reader.readUInt16()
        var (source, destination, code, content): (NetBIOSName?, NetBIOSName?, UInt8?, Data) = (nil, nil, nil, Data())
        switch kind {
        case .directUnique, .directGroup, .broadcast:
            _ = try reader.readUInt16()
            let offset = try reader.readUInt16()
            source = try reader.readNetBIOSName()
            destination = try reader.readNetBIOSName()
            if offset == 0 { content = reader.readRemaining() }
        case .error: code = try reader.readUInt8()
        case .query, .positiveReply, .negativeReply: destination = try reader.readNetBIOSName()
        }
        (self.source, self.destination, errorCode, self.content) = (source, destination, code, content)
    }
}

/// A message to a mailslot, which Windows sends in datagrams as a transaction of SMB 1.
public struct MailslotMessage: Sendable, Hashable {
    /// `\MAILSLOT\BROWSE`.
    public let name: String
    public let data: Data

    public static func parse(_ data: Data) -> MailslotMessage? { try? MailslotMessage(data) }

    private init(_ data: Data) throws {
        var reader = ByteReader(data)
        guard try reader.readBytes(5).elementsEqual([0xFF, 0x53, 0x4D, 0x42, 0x25]) else {
            throw DecodingError.invalidValue(field: "SMB command", value: 0)
        }
        try reader.skip(27)
        // Fourteen words and three of its own for a mailslot, then the name.
        guard try reader.readUInt8() == 17 else { throw DecodingError.invalidValue(field: "SMB word count", value: 0) }
        try reader.skip(22)
        let count = Int(try reader.readUInt16LE())
        let offset = Int(try reader.readUInt16LE())
        try reader.skip(8 + 2)
        name = try reader.readZeroTerminatedText()
        guard offset >= reader.bytesRead, offset + count <= data.count else {
            throw DecodingError.insufficientBytes(needed: offset + count, available: data.count)
        }
        self.data = data.dropFirst(offset).prefix(count)
    }
}

/// What computers tell each other in `\MAILSLOT\BROWSE` to keep the list of their network ([MS-BRWS]).
public enum BrowserMessage: Sendable, Hashable {
    public struct Announcement: Sendable, Hashable {
        /// The host, or the domain or workgroup.
        public let name: String
        /// The version of Windows.
        public let version: String
        public let serverType: UInt32
        public let comment: String
    }
    case host(Announcement)
    case localMaster(Announcement)
    /// The comment is the name of the master browser.
    case domain(Announcement)
    case announcementRequest(from: String)
    case election(from: String, criteria: UInt32)
    case backupListRequest(count: UInt8)
    case backupList([String])
    case becomeBackup(String)
    case masterAnnouncement(String)
    case other(UInt8)

    public init?(_ data: Data) {
        var reader = ByteReader(data)
        guard let message = try? Self.read(&reader) else { return nil }
        self = message
    }

    private static func read(_ reader: inout ByteReader) throws -> BrowserMessage {
        func announcement(_ reader: inout ByteReader) throws -> Announcement {
            try reader.skip(5)
            let name = try reader.readBytes(16).prefix { $0 != 0 }
            let version = "\(try reader.readUInt8()).\(try reader.readUInt8())"
            let type = try reader.readUInt32LE()
            try reader.skip(4)
            return Announcement(
                name: String(decoding: name, as: UTF8.self), version: version, serverType: type, comment: try reader.readZeroTerminatedText())
        }
        switch try reader.readUInt8() {
        case 1: return .host(try announcement(&reader))
        case 2:
            try reader.skip(1)
            return .announcementRequest(from: try reader.readZeroTerminatedText())
        case 8:
            try reader.skip(1)
            let criteria = try reader.readUInt32LE()
            try reader.skip(8)
            return .election(from: try reader.readZeroTerminatedText(), criteria: criteria)
        case 9: return .backupListRequest(count: try reader.readUInt8())
        case 10:
            let count = try reader.readUInt8()
            try reader.skip(4)
            return .backupList(try readList(count) { _ in try reader.readZeroTerminatedText() })
        case 11: return .becomeBackup(try reader.readZeroTerminatedText())
        case 12: return .domain(try announcement(&reader))
        case 13: return .masterAnnouncement(try reader.readZeroTerminatedText())
        case 15: return .localMaster(try announcement(&reader))
        case let code: return .other(code)
        }
    }

    public var kind: String {
        switch self {
        case .host: "host-announcement"
        case .localMaster: "local-master-announcement"
        case .domain: "domain-announcement"
        case .announcementRequest: "announcement-request"
        case .election: "election"
        case .backupListRequest: "backup-list-request"
        case .backupList: "backup-list"
        case .becomeBackup: "become-backup"
        case .masterAnnouncement: "master-announcement"
        case .other(let code): "type-\(code)"
        }
    }
}

// MARK: Session service

/// A message of the session service, TCP port 139. After the session is set up, each carries one
/// message of SMB.
public enum NetBIOSSessionMessage: Sendable, Hashable {
    case message(length: Int)
    case request(called: NetBIOSName, calling: NetBIOSName)
    case accepted
    case refused(UInt8)
    case redirected(to: IPv4Address, port: UInt16)
    case keepAlive

    public enum ParseResult: Sendable, Hashable {
        case incomplete
        case malformed
        /// The bytes do not count the content of a ``message(length:)``.
        case message(NetBIOSSessionMessage, bytesConsumed: Int)
    }

    public static func parse(_ data: Data) -> ParseResult {
        var reader = ByteReader(data)
        guard let type = try? reader.readUInt8(), let flags = try? reader.readUInt8(), let low = try? reader.readUInt16() else {
            return .incomplete
        }
        let length = Int(flags & 1) << 16 | Int(low)
        if type == 0 { return .message(.message(length: length), bytesConsumed: 4) }
        guard (0x81...0x85).contains(type), length <= 512 else { return .malformed }
        guard let body = try? reader.readBytes(length) else { return .incomplete }
        var content = ByteReader(body)
        let message: NetBIOSSessionMessage?
        switch type {
        case 0x81:
            message = (try? content.readNetBIOSName()).flatMap { called in
                (try? content.readNetBIOSName()).map { .request(called: called, calling: $0) }
            }
        case 0x82: message = .accepted
        case 0x83: message = (try? content.readUInt8()).map { .refused($0) }
        case 0x84:
            message = (try? content.readUInt32()).flatMap { address in
                (try? content.readUInt16()).map { .redirected(to: IPv4Address(rawValue: address), port: $0) }
            }
        default: message = .keepAlive
        }
        return message.map { .message($0, bytesConsumed: 4 + length) } ?? .malformed
    }

    /// Why a server refused a session.
    public static func reason(_ code: UInt8) -> String {
        switch code {
        case 0x80: "not listening on called name"
        case 0x81: "not listening for calling name"
        case 0x82: "called name not present"
        case 0x83: "insufficient resources"
        default: "unspecified error"
        }
    }
}
