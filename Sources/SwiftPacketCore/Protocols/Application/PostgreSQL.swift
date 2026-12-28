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
            var isTerminated = false
            let bb = body.startIndex
            var pos = 0
            while pos < body.count {
                let code = body[bb + pos]
                pos += 1
                if code == 0 {
                    isTerminated = pos == body.count
                    break
                }
                let start = pos
                while pos < body.count && body[bb + pos] != 0 { pos += 1 }
                let val = String(decoding: body[(bb + start)..<(bb + pos)], as: UTF8.self)
                fields[String(UnicodeScalar(code))] = val
                if pos < body.count { pos += 1 }  // skip NUL
            }
            // A frontend Execute has the same type byte: a portal name and a
            // row limit, which do not read as fields up to a final zero byte.
            guard isTerminated, !fields.isEmpty else {
                return .other(type: msgType, payload: Data(body), consumed: total)
            }
            return .errorResponse(fields: fields, consumed: total)

        default:
            return .other(type: msgType, payload: Data(body), consumed: total)
        }
    }
}
