import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// A frame of the WebSocket protocol (RFC 6455). It follows an HTTP/1.1 upgrade, or an extended
/// CONNECT on a stream of HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220).
public struct WebSocketFrame: Sendable, Equatable {
    public enum Opcode: Sendable, Hashable {
        case continuation
        case text
        case binary
        case close
        case ping
        case pong
        case other(UInt8)

        init(_ value: UInt8) {
            switch value {
            case 0: self = .continuation
            case 1: self = .text
            case 2: self = .binary
            case 8: self = .close
            case 9: self = .ping
            case 10: self = .pong
            default: self = .other(value)
            }
        }
    }
    public let opcode: Opcode
    /// Whether this frame ends its message.
    public let isFinal: Bool
    /// Whether the message is compressed (RFC 7692), which its first frame says.
    public let isCompressed: Bool
    /// The other two reserved bits.
    public let reservedBits: UInt8
    /// Only clients mask what they send.
    public let isMasked: Bool
    /// The payload without its mask.
    public let payload: Data
    public let wireLength: Int

    /// Reads one frame at the start of the bytes. Returns nil if it is incomplete.
    public static func parse(_ bytes: Data) throws -> WebSocketFrame? {
        var reader = ByteReader(bytes)
        guard reader.remaining >= 2 else { return nil }
        let first = try reader.readUInt8()
        let second = try reader.readUInt8()
        var length = Int(second & 0x7F)
        if first & 8 != 0, length > 125 || first >> 7 == 0 {
            throw DecodingError.malformed("WebSocket control frame is too long or fragmented")
        }
        if length == 126 {
            guard reader.remaining >= 2 else { return nil }
            length = Int(try reader.readUInt16())
        } else if length == 127 {
            guard reader.remaining >= 8 else { return nil }
            let value = try reader.readUInt64()
            guard value <= UInt64(Int64.max) else {
                throw DecodingError.malformed("WebSocket payload length")
            }
            length = Int(value)
        }
        let isMasked = second >> 7 == 1
        guard reader.remaining >= (isMasked ? 4 : 0) else { return nil }
        let mask = isMasked ? [UInt8](try reader.readBytes(4)) : []
        guard reader.remaining >= length else { return nil }
        var payload = try reader.readBytes(length)
        if isMasked {
            payload = Data(payload.enumerated().map { $0.element ^ mask[$0.offset & 3] })
        }
        return WebSocketFrame(
            opcode: Opcode(first & 15), isFinal: first >> 7 == 1, isCompressed: first & 0x40 != 0,
            reservedBits: first >> 4 & 3, isMasked: isMasked, payload: payload,
            wireLength: bytes.count - reader.remaining)
    }

    /// The text of a text frame, if it holds whole characters.
    public var text: String? { opcode == .text && !isCompressed ? String(data: payload, encoding: .utf8) : nil }
    /// Why the connection closes. A close frame may leave this out.
    public var closeCode: UInt16? {
        guard opcode == .close, payload.count >= 2 else { return nil }
        return UInt16(payload[payload.startIndex]) << 8 | UInt16(payload[payload.startIndex + 1])
    }
    public var closeReason: String? {
        closeCode == nil ? nil : String(data: payload.dropFirst(2), encoding: .utf8)
    }

    /// The registered name of a close code, or nil.
    public static func closeCodeName(_ code: UInt16) -> String? {
        switch code {
        case 1000: "normal closure"
        case 1001: "going away"
        case 1002: "protocol error"
        case 1003: "unsupported data"
        case 1005: "no status received"
        case 1006: "abnormal closure"
        case 1007: "invalid payload"
        case 1008: "policy violation"
        case 1009: "message too big"
        case 1010: "mandatory extension"
        case 1011: "internal error"
        case 1012: "service restart"
        case 1013: "try again later"
        case 1014: "bad gateway"
        case 1015: "TLS handshake"
        default: nil
        }
    }

    /// The `Sec-WebSocket-Accept` value that a server must return for a key.
    public static func acceptValue(forKey key: String) -> String {
        Data(Insecure.SHA1.hash(data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))).base64EncodedString()
    }
}
