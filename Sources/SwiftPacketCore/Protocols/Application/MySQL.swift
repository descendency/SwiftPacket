import Foundation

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
            // Length-encoded integer: up to 250 in one byte, or a marker
            // followed by 2, 3, or 8 little-endian bytes.
            let first = payload[b + pos]
            pos += 1
            var authLen = first < 251 ? UInt64(first) : 0
            let extraBytes = [0xFC: 2, 0xFD: 3, 0xFE: 8][first] ?? 0
            for i in 0..<min(extraBytes, payload.count - pos) {
                authLen |= UInt64(payload[b + pos + i]) << UInt64(8 * i)
            }
            pos += extraBytes
            pos = authLen > UInt64(max(0, payload.count - pos)) ? payload.count : pos + Int(authLen)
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
            pos = min(payload.count, end + 1)
        }
        var attributes: [String: String] = [:]
        if (capabilities & 0x0010_0000) != 0, pos < payload.count {  // CLIENT_CONNECT_ATTRS
            var reader = ByteReader(payload.dropFirst(pos))
            if let list = try? reader.readMySQLBytes() {
                var reader = ByteReader(list)
                while let name = try? reader.readMySQLText(), let value = try? reader.readMySQLText() {
                    attributes[name] = value
                }
            }
        }

        return MySQLHandshakeResponse(
            capabilities: capabilities,
            maxPacketSize: maxPacketSize,
            username: username,
            database: database,
            authPluginName: authPlugin,
            attributes: attributes)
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
    /// What the client tells about itself, such as `program_name`.
    public var attributes: [String: String] = [:]
}
