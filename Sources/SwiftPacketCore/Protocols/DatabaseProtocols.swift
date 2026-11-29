import Foundation

// MARK: - PostgreSQL Wire Protocol v3 (SP-35)

/// A statelessly framed PostgreSQL v3 wire-protocol message.
public enum PostgreSQLMessage: Sendable, Equatable {
    /// Client `SSLRequest` startup packet (length 8, code `80877103`).
    case sslRequest(consumed: Int)
    /// Client `StartupMessage` (protocol 3.0) with key/value parameters (`user`, `database`, `application_name`, …).
    case startup(protocolMajor: UInt16, protocolMinor: UInt16, parameters: [String: String], consumed: Int)
    /// Frontend Simple Query (`'Q'`) carrying SQL text.
    case query(sql: String, consumed: Int)
    /// Frontend Extended Query `Parse` (`'P'`) carrying statement name and SQL text.
    case parse(statement: String, sql: String, consumed: Int)
    /// Backend `Authentication` (`'R'`) message with auth type (0 = OK, 3 = cleartext, 5 = MD5, 10 = SASL).
    case authentication(authType: UInt32, consumed: Int)
    /// Backend `ErrorResponse` (`'E'`) with single-character field keys (`"S"` severity, `"C"` SQLSTATE, `"M"` message).
    case errorResponse(fields: [String: String], consumed: Int)
    /// Any other framed typed message (`typeByte`, raw body payload).
    case other(type: UInt8, payload: Data, consumed: Int)

    public var bytesConsumed: Int {
        switch self {
        case let .sslRequest(c),
            let .startup(_, _, _, c),
            let .query(_, c),
            let .parse(_, _, c),
            let .authentication(_, c),
            let .errorResponse(_, c),
            let .other(_, _, c):
            return c
        }
    }
}

/// Stateless PostgreSQL v3 message framer.
public enum PostgreSQLFramer {
    /// Parses a PostgreSQL startup-phase packet (`SSLRequest` or `StartupMessage`
    /// without a leading type byte).
    public static func parseStartup(_ data: Data) -> PostgreSQLMessage? {
        guard data.count >= 8 else { return nil }
        let b = data.startIndex
        let length =
            Int(data[b]) << 24 | Int(data[b + 1]) << 16
            | Int(data[b + 2]) << 8 | Int(data[b + 3])
        guard length >= 8, length <= 65_536, data.count >= length else { return nil }
        let code =
            UInt32(data[b + 4]) << 24 | UInt32(data[b + 5]) << 16
            | UInt32(data[b + 6]) << 8 | UInt32(data[b + 7])
        if length == 8 && code == 80_877_103 {
            return .sslRequest(consumed: 8)
        }
        let major = UInt16(code >> 16)
        let minor = UInt16(code & 0xFFFF)
        guard major == 3 && minor == 0 else { return nil }

        // Parse NUL-terminated key/value pairs ending with an empty key (0x00).
        var params: [String: String] = [:]
        var cursor = 8
        func readCString() -> String? {
            guard cursor < length else { return nil }
            var end = cursor
            while end < length && data[b + end] != 0 { end += 1 }
            guard end < length else { return nil }
            let str = String(decoding: data[(b + cursor)..<(b + end)], as: UTF8.self)
            cursor = end + 1
            return str
        }
        while cursor < length {
            guard let key = readCString(), !key.isEmpty else { break }
            guard let val = readCString() else { break }
            params[key] = val
        }
        return .startup(protocolMajor: major, protocolMinor: minor, parameters: params, consumed: length)
    }

    /// Parses one post-startup typed PostgreSQL message (`1-byte type + 4-byte length + body`).
    public static func parseMessage(_ data: Data, maximumMessageLength: Int = 16 * 1024 * 1024) -> PostgreSQLMessage? {
        guard data.count >= 5 else { return nil }
        let b = data.startIndex
        let msgType = data[b]
        let length =
            Int(data[b + 1]) << 24 | Int(data[b + 2]) << 16
            | Int(data[b + 3]) << 8 | Int(data[b + 4])
        guard length >= 4, length <= maximumMessageLength else { return nil }
        let total = 1 + length
        guard data.count >= total else { return nil }
        let body = data[(b + 5)..<(b + total)]

        switch msgType {
        case UInt8(ascii: "Q"):  // Simple Query
            let sqlBytes = body.last == 0 ? body.dropLast() : body
            let sql = String(decoding: sqlBytes, as: UTF8.self)
            return .query(sql: sql, consumed: total)

        case UInt8(ascii: "P"):  // Parse (statement\0query\0...)
            let bb = body.startIndex
            var i = 0
            while i < body.count && body[bb + i] != 0 { i += 1 }
            let stmt = String(decoding: body[bb..<(bb + i)], as: UTF8.self)
            var j = i + 1
            while j < body.count && body[bb + j] != 0 { j += 1 }
            let sql = (i + 1 <= body.count)
                ? String(decoding: body[(bb + i + 1)..<(bb + min(j, body.count))], as: UTF8.self)
                : ""
            return .parse(statement: stmt, sql: sql, consumed: total)

        case UInt8(ascii: "R"):  // Authentication
            guard body.count >= 4 else { return .other(type: msgType, payload: Data(body), consumed: total) }
            let bb = body.startIndex
            let authType =
                UInt32(body[bb]) << 24 | UInt32(body[bb + 1]) << 16
                | UInt32(body[bb + 2]) << 8 | UInt32(body[bb + 3])
            return .authentication(authType: authType, consumed: total)

        case UInt8(ascii: "E"):  // ErrorResponse
            var fields: [String: String] = [:]
            let bb = body.startIndex
            var pos = 0
            while pos < body.count {
                let code = body[bb + pos]
                pos += 1
                if code == 0 { break }
                let start = pos
                while pos < body.count && body[bb + pos] != 0 { pos += 1 }
                let val = String(decoding: body[(bb + start)..<(bb + pos)], as: UTF8.self)
                fields[String(UnicodeScalar(code))] = val
                if pos < body.count { pos += 1 }  // skip NUL
            }
            return .errorResponse(fields: fields, consumed: total)

        default:
            return .other(type: msgType, payload: Data(body), consumed: total)
        }
    }
}

// MARK: - MySQL / MariaDB Wire Protocol (SP-36)

/// A framed MySQL / MariaDB packet (`3-byte LE length + 1-byte sequenceID + payload`).
public struct MySQLPacket: Sendable, Equatable {
    public let sequenceID: UInt8
    public let payload: Data
    public let bytesConsumed: Int

    /// Frames one MySQL packet from the start of `data`, or `nil` if incomplete.
    public static func parse(_ data: Data) -> MySQLPacket? {
        guard data.count >= 4 else { return nil }
        let b = data.startIndex
        let len = Int(data[b]) | Int(data[b + 1]) << 8 | Int(data[b + 2]) << 16
        let seq = data[b + 3]
        guard data.count >= 4 + len else { return nil }
        let payload = data[(b + 4)..<(b + 4 + len)]
        return MySQLPacket(sequenceID: seq, payload: Data(payload), bytesConsumed: 4 + len)
    }

    /// Parses a server Initial Handshake v10 packet (protocol version byte `0x0A`).
    public func parseInitialHandshake() -> MySQLInitialHandshake? {
        guard sequenceID == 0, payload.count >= 20 else { return nil }
        let b = payload.startIndex
        guard payload[b] == 0x0A else { return nil }  // protocol version 10
        var pos = 1
        while pos < payload.count && payload[b + pos] != 0 { pos += 1 }
        guard pos < payload.count else { return nil }
        let serverVersion = String(decoding: payload[(b + 1)..<(b + pos)], as: UTF8.self)
        pos += 1  // skip NUL
        guard pos + 4 + 8 + 1 + 2 <= payload.count else { return nil }
        let connID =
            UInt32(payload[b + pos]) | UInt32(payload[b + pos + 1]) << 8
            | UInt32(payload[b + pos + 2]) << 16 | UInt32(payload[b + pos + 3]) << 24
        pos += 4 + 8 + 1  // connID(4) + auth_plugin_data_part_1(8) + filler(1)
        let capLow = UInt32(payload[b + pos]) | UInt32(payload[b + pos + 1]) << 8
        pos += 2
        var capabilities = capLow
        var authPluginName: String?
        if pos + 1 + 2 + 2 + 1 + 10 <= payload.count {
            pos += 1 + 2  // charset(1) + statusFlags(2)
            let capHigh = UInt32(payload[b + pos]) | UInt32(payload[b + pos + 1]) << 8
            capabilities |= capHigh << 16
            pos += 2
            let authDataLen = Int(payload[b + pos])
            pos += 1 + 10  // auth_plugin_data_len(1) + reserved(10)
            let part2Len = max(13, authDataLen - 8)
            if pos + part2Len <= payload.count {
                pos += part2Len
                if (capabilities & 0x0008_0000) != 0, pos < payload.count {  // CLIENT_PLUGIN_AUTH
                    var end = pos
                    while end < payload.count && payload[b + end] != 0 { end += 1 }
                    authPluginName = String(decoding: payload[(b + pos)..<(b + end)], as: UTF8.self)
                }
            }
        }
        return MySQLInitialHandshake(
            serverVersion: serverVersion,
            connectionID: connID,
            capabilities: capabilities,
            authPluginName: authPluginName)
    }

    /// Parses a client `HandshakeResponse41` (sequence ID 1, `CLIENT_PROTOCOL_41`).
    public func parseHandshakeResponse() -> MySQLHandshakeResponse? {
        guard payload.count >= 33 else { return nil }
        let b = payload.startIndex
        let capabilities =
            UInt32(payload[b]) | UInt32(payload[b + 1]) << 8
            | UInt32(payload[b + 2]) << 16 | UInt32(payload[b + 3]) << 24
        guard (capabilities & 0x0000_0200) != 0 else { return nil }  // CLIENT_PROTOCOL_41
        let maxPacketSize =
            UInt32(payload[b + 4]) | UInt32(payload[b + 5]) << 8
            | UInt32(payload[b + 6]) << 16 | UInt32(payload[b + 7]) << 24
        var pos = 32  // capabilities(4) + maxPacketSize(4) + charset(1) + reserved(23)
        var userEnd = pos
        while userEnd < payload.count && payload[b + userEnd] != 0 { userEnd += 1 }
        guard userEnd < payload.count else { return nil }
        let username = String(decoding: payload[(b + pos)..<(b + userEnd)], as: UTF8.self)
        pos = userEnd + 1

        // Skip auth response bytes depending on capability flags.
        if (capabilities & 0x0020_0000) != 0 {  // CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            guard pos < payload.count else {
                return MySQLHandshakeResponse(
                    capabilities: capabilities, maxPacketSize: maxPacketSize,
                    username: username, database: nil, authPluginName: nil)
            }
            let first = Int(payload[b + pos])
            pos += 1 + (first < 251 ? first : 0)
        } else if (capabilities & 0x0000_8000) != 0 {  // CLIENT_SECURE_CONNECTION
            guard pos < payload.count else {
                return MySQLHandshakeResponse(
                    capabilities: capabilities, maxPacketSize: maxPacketSize,
                    username: username, database: nil, authPluginName: nil)
            }
            let authLen = Int(payload[b + pos])
            pos += 1 + authLen
        } else {
            while pos < payload.count && payload[b + pos] != 0 { pos += 1 }
            if pos < payload.count { pos += 1 }
        }

        var database: String?
        if (capabilities & 0x0000_0008) != 0, pos < payload.count {  // CLIENT_CONNECT_WITH_DB
            var dbEnd = pos
            while dbEnd < payload.count && payload[b + dbEnd] != 0 { dbEnd += 1 }
            database = String(decoding: payload[(b + pos)..<(b + dbEnd)], as: UTF8.self)
            pos = min(payload.count, dbEnd + 1)
        }
        var authPlugin: String?
        if (capabilities & 0x0008_0000) != 0, pos < payload.count {  // CLIENT_PLUGIN_AUTH
            var end = pos
            while end < payload.count && payload[b + end] != 0 { end += 1 }
            authPlugin = String(decoding: payload[(b + pos)..<(b + end)], as: UTF8.self)
        }

        return MySQLHandshakeResponse(
            capabilities: capabilities,
            maxPacketSize: maxPacketSize,
            username: username,
            database: database,
            authPluginName: authPlugin)
    }

    /// If this is a `COM_QUERY` (`0x03`) command packet, returns the SQL string.
    public var comQuerySQL: String? {
        guard let first = payload.first, first == 0x03 else { return nil }
        return String(decoding: payload.dropFirst(), as: UTF8.self)
    }
}

public struct MySQLInitialHandshake: Sendable, Equatable {
    public let serverVersion: String
    public let connectionID: UInt32
    public let capabilities: UInt32
    public let authPluginName: String?
}

public struct MySQLHandshakeResponse: Sendable, Equatable {
    public let capabilities: UInt32
    public let maxPacketSize: UInt32
    public let username: String
    public let database: String?
    public let authPluginName: String?
}

// MARK: - Redis RESP2 / RESP3 Stateless Framer (SP-37)

/// A parsed Redis Serialization Protocol (RESP2 / RESP3) value.
public enum RESPValue: Sendable, Equatable {
    case simpleString(String)
    case error(String)
    case integer(Int64)
    case bulkString(Data)
    case null
    case array([RESPValue])
    /// RESP3 boolean (`#t` / `#f`).
    case boolean(Bool)
    /// RESP3 double (`,<float>`).
    case double(Double)

    /// Convenience UTF-8 view for `.simpleString` or `.bulkString`.
    public var stringValue: String? {
        switch self {
        case let .simpleString(s): return s
        case let .bulkString(d): return String(decoding: d, as: UTF8.self)
        default: return nil
        }
    }

    /// Convenience command arguments when this value is an array of bulk/simple strings
    /// (standard Redis client command framing, e.g. `["GET", "mykey"]`).
    public var commandArguments: [String]? {
        guard case let .array(items) = self else { return nil }
        let args = items.compactMap(\.stringValue)
        return args.count == items.count ? args : nil
    }
}

/// Three-way outcome of framing one RESP2/RESP3 value from a byte stream.
public enum RESPParseResult: Sendable, Equatable {
    case incomplete
    case malformed
    case value(RESPValue, consumed: Int)
}

/// Stateless Redis RESP2/RESP3 framer with bounded recursion depth.
public enum RESPFramer {
    public static let defaultMaxDepth = 16
    public static let defaultMaxBulkLength = 16 * 1024 * 1024

    /// Parses one complete RESP2/RESP3 value from the start of `data`.
    public static func parse(
        _ data: Data,
        maxDepth: Int = defaultMaxDepth,
        maxBulkLength: Int = defaultMaxBulkLength
    ) -> RESPParseResult {
        parseNode(data, offset: 0, depth: 0, maxDepth: maxDepth, maxBulkLength: maxBulkLength)
    }

    private static func findCRLF(_ data: Data, from start: Int) -> Int? {
        let base = data.startIndex
        var i = start
        while i + 1 < data.count {
            if data[base + i] == 0x0D && data[base + i + 1] == 0x0A {
                return i
            }
            i += 1
        }
        return nil
    }

    private static func parseNode(
        _ data: Data,
        offset: Int,
        depth: Int,
        maxDepth: Int,
        maxBulkLength: Int
    ) -> RESPParseResult {
        guard depth <= maxDepth else { return .malformed }
        guard offset < data.count else { return .incomplete }
        let base = data.startIndex
        let prefix = data[base + offset]

        guard let crlf = findCRLF(data, from: offset + 1) else {
            return .incomplete
        }
        let lineSlice = data[(base + offset + 1)..<(base + crlf)]
        let nextOffset = crlf + 2

        switch prefix {
        case UInt8(ascii: "+"):
            return .value(.simpleString(String(decoding: lineSlice, as: UTF8.self)), consumed: nextOffset - offset)

        case UInt8(ascii: "-"):
            return .value(.error(String(decoding: lineSlice, as: UTF8.self)), consumed: nextOffset - offset)

        case UInt8(ascii: ":"):
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let n = Int64(text) else { return .malformed }
            return .value(.integer(n), consumed: nextOffset - offset)

        case UInt8(ascii: "_"):  // RESP3 Null `_\r\n`
            guard lineSlice.isEmpty else { return .malformed }
            return .value(.null, consumed: nextOffset - offset)

        case UInt8(ascii: "#"):  // RESP3 Boolean `#t\r\n` / `#f\r\n`
            let text = String(decoding: lineSlice, as: UTF8.self)
            if text == "t" { return .value(.boolean(true), consumed: nextOffset - offset) }
            if text == "f" { return .value(.boolean(false), consumed: nextOffset - offset) }
            return .malformed

        case UInt8(ascii: ","):  // RESP3 Double
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let d = Double(text) else { return .malformed }
            return .value(.double(d), consumed: nextOffset - offset)

        case UInt8(ascii: "$"):  // Bulk string
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let len = Int(text) else { return .malformed }
            if len == -1 { return .value(.null, consumed: nextOffset - offset) }
            guard len >= 0, len <= maxBulkLength else { return .malformed }
            let (endData, o1) = nextOffset.addingReportingOverflow(len)
            let (endWithCRLF, o2) = endData.addingReportingOverflow(2)
            if o1 || o2 { return .malformed }
            guard data.count >= endWithCRLF else { return .incomplete }
            guard data[base + endData] == 0x0D && data[base + endData + 1] == 0x0A else {
                return .malformed
            }
            let payload = Data(data[(base + nextOffset)..<(base + endData)])
            return .value(.bulkString(payload), consumed: endWithCRLF - offset)

        case UInt8(ascii: "*"):  // Array
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let count = Int(text) else { return .malformed }
            if count == -1 { return .value(.null, consumed: nextOffset - offset) }
            guard count >= 0, count <= 10_000 else { return .malformed }
            var elements: [RESPValue] = []
            elements.reserveCapacity(min(count, 64))
            var cursor = nextOffset
            for _ in 0..<count {
                switch parseNode(
                    data, offset: cursor, depth: depth + 1,
                    maxDepth: maxDepth, maxBulkLength: maxBulkLength)
                {
                case .incomplete: return .incomplete
                case .malformed: return .malformed
                case let .value(elem, consumed):
                    elements.append(elem)
                    cursor += consumed
                }
            }
            return .value(.array(elements), consumed: cursor - offset)

        default:
            return .malformed
        }
    }
}
