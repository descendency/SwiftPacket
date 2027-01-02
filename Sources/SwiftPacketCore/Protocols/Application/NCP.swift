import Foundation

// MARK: - NetWare Core Protocol over TCP (port 524)

/// A request or reply of a NetWare server, with the frame that TCP needs.
public struct NCPMessage: Sendable, Hashable {
    public enum Body: Sendable, Hashable {
        /// The function, and the part of it for a group of functions.
        case request(function: UInt8, subfunction: UInt8?)
        /// Zero for success, and whether the server wants to end the connection.
        case reply(completionCode: UInt8, connectionStatus: UInt8)
        case createConnection
        case destroyConnection
        /// The server is still at work.
        case busy
        case other
    }

    /// 0x2222 for a request and 0x3333 for a reply.
    public let type: UInt16
    public let sequence: UInt8
    public let connection: UInt16
    public let task: UInt8
    public let body: Body
    /// The name of the object that logs in, if that is what the request is for. Its password is not read.
    public let objectName: String?
    /// What follows the function or the code.
    public let contentLength: Int

    /// Large enough for every message of a server.
    public static let maximumLength = 1 << 20

    public enum ParseResult: Sendable, Hashable {
        case incomplete
        case malformed
        /// Counted from the frame, of which the end can be missing.
        case message(NCPMessage, length: Int)
    }

    /// Whether the bytes are a frame of a client or server.
    public static func looksLikeNCP(_ data: Data) -> Bool {
        guard data.count >= 8, data.starts(with: Self.client) || data.starts(with: Self.server) else { return false }
        return (16...maximumLength).contains(length(data))
    }
    private static let client = Data("DmdT".utf8)
    private static let server = Data("tNcP".utf8)
    private static func length(_ data: Data) -> Int { data.dropFirst(4).prefix(4).reduce(0) { $0 << 8 | Int($1) } }

    /// Reads the message at the start of `data`. The content does not have to be there.
    public static func parse(_ data: Data) -> ParseResult {
        guard data.count >= 8 else { return .incomplete }
        guard looksLikeNCP(data) else { return .malformed }
        let isClient = data.starts(with: client)
        let length = length(data)
        // A client tells its version and the size of its buffer as well.
        let head = isClient ? 16 : 8
        guard length >= head + (isClient ? 6 : 8) else { return .malformed }
        // A request to log in has a name behind its key.
        guard data.count >= min(length, head + 72) else { return .incomplete }
        var reader = ByteReader(data.prefix(length).dropFirst(head))
        guard let message = try? NCPMessage(&reader, length - head) else { return .malformed }
        return .message(message, length: length)
    }

    private init(_ reader: inout ByteReader, _ length: Int) throws {
        type = try reader.readUInt16()
        sequence = try reader.readUInt8()
        let low = try reader.readUInt8()
        task = try reader.readUInt8()
        connection = UInt16(try reader.readUInt8()) << 8 | UInt16(low)
        var name: String?
        switch type {
        case 0x1111: body = .createConnection
        case 0x2222:
            let function = try reader.readUInt8()
            var part: UInt8?
            if Self.groupsWithLength.contains(function) {
                _ = try reader.readUInt16()
                part = try reader.readUInt8()
            } else if Self.groups.contains(function) {
                part = try reader.readUInt8()
            }
            body = .request(function: function, subfunction: part)
            if function == 23, part == 20 || part == 24 {
                try reader.skip(part == 24 ? 10 : 2)
                let count = Int(try reader.readUInt8())
                if count <= 48 { name = String(decoding: try reader.readBytes(count), as: UTF8.self) }
            }
        case 0x3333: body = .reply(completionCode: try reader.readUInt8(), connectionStatus: try reader.readUInt8())
        case 0x5555: body = .destroyConnection
        case 0x9999: body = .busy
        default: body = .other
        }
        objectName = name
        contentLength = max(0, length - reader.bytesRead)
    }

    private static let groupsWithLength: Set<UInt8> = [21, 22, 23, 35, 36, 88, 114, 123]
    private static let groups: Set<UInt8> = [32, 34, 86, 87, 89, 90, 104, 111]

    /// The name of a function or group, or its number.
    public static func name(ofFunction number: UInt8) -> String { functions[number] ?? "FUNCTION_\(number)" }
    /// With the name of its part, such as `BINDERY.KEYED_LOGIN`, or its number.
    public static func name(ofFunction number: UInt8, _ part: UInt8?) -> String {
        guard let part else { return name(ofFunction: number) }
        return "\(name(ofFunction: number)).\((number == 23 ? bindery[part] : nil) ?? String(part))"
    }
    private static let bindery: [UInt8: String] = [
        17: "GET_SERVER_INFORMATION", 20: "LOGIN", 23: "GET_LOGIN_KEY", 24: "KEYED_LOGIN", 53: "GET_OBJECT_ID", 54: "GET_OBJECT_NAME",
        55: "SCAN_OBJECT", 61: "READ_PROPERTY", 70: "GET_ACCESS_LEVEL", 74: "KEYED_VERIFY_PASSWORD", 75: "KEYED_CHANGE_PASSWORD",
    ]
    private static let functions: [UInt8: String] = [
        18: "GET_VOLUME_INFO", 20: "GET_DATE_AND_TIME", 21: "MESSAGE", 22: "DIRECTORY", 23: "BINDERY", 24: "END_OF_JOB",
        25: "LOGOUT", 32: "SEMAPHORE", 33: "NEGOTIATE_BUFFER_SIZE", 34: "TRANSACTION_TRACKING", 35: "AFP", 36: "NCP_EXTENSION",
        61: "COMMIT_FILE", 62: "FILE_SEARCH_INITIALIZE", 63: "FILE_SEARCH_CONTINUE", 64: "SEARCH_FOR_FILE", 65: "OPEN_FILE_OLD",
        66: "CLOSE_FILE", 67: "CREATE_FILE", 68: "ERASE_FILE", 69: "RENAME_FILE", 70: "SET_FILE_ATTRIBUTES", 71: "GET_FILE_SIZE",
        72: "READ_FILE", 73: "WRITE_FILE", 74: "COPY_FILE", 75: "SET_FILE_TIME", 76: "OPEN_FILE", 77: "CREATE_NEW_FILE",
        86: "EXTENDED_ATTRIBUTE", 87: "ENHANCED_FILE", 88: "AUDITING", 89: "ENHANCED_FILE_64", 90: "DATA_MIGRATION",
        97: "GET_BIG_PACKET_SIZE", 101: "PACKET_BURST", 104: "DIRECTORY_SERVICES", 111: "SEMAPHORE_2", 114: "TIME_SYNCHRONIZATION",
        123: "SERVER_STATISTICS",
    ]

    /// What a completion code means, `nil` for one that differs by function.
    public static func meaning(ofCode code: UInt8) -> String? {
        switch code {
        case 0x00: "OK"
        case 0x80: "FILE_IN_USE"
        case 0x84: "NO_CREATE_PRIVILEGES"
        case 0x88: "INVALID_FILE_HANDLE"
        case 0x89: "NO_SEARCH_PRIVILEGES"
        case 0x93: "NO_READ_PRIVILEGES"
        case 0x94: "NO_WRITE_PRIVILEGES"
        case 0x96: "SERVER_OUT_OF_MEMORY"
        case 0x98: "VOLUME_DOES_NOT_EXIST"
        case 0x9B: "BAD_DIRECTORY_HANDLE"
        case 0x9C: "INVALID_PATH"
        case 0xC5: "LOGIN_LOCKOUT"
        case 0xDE: "BAD_PASSWORD"
        case 0xDF: "PASSWORD_EXPIRED"
        case 0xFB: "INVALID_FUNCTION"
        case 0xFF: "FAILURE"
        default: nil
        }
    }
}
