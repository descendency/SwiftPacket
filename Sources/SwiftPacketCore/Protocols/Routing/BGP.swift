import Foundation

// MARK: - BGP-4 Stateless Framer (RFC 4271, TCP 179)

/// A parsed BGP-4 message (RFC 4271, TCP port 179).
public struct BGPMessage: Sendable, Hashable {
    public enum MessageType: UInt8, Sendable, Hashable {
        case open = 1
        case update = 2
        case notification = 3
        case keepalive = 4
        case routeRefresh = 5
    }

    public let type: MessageType
    public let length: UInt16
    public let body: Data
    public let bytesConsumed: Int

    /// Frames one BGP message from a TCP stream buffer (16-byte `0xFF` marker,
    /// 2-byte length, 1-byte type, body). Messages may exceed 4096 bytes (RFC 8654). Returns `nil` if incomplete or invalid.
    public static func parse(_ data: Data) -> BGPMessage? {
        guard data.count >= 19 else { return nil }
        let b = data.startIndex
        for i in 0..<16 where data[b + i] != 0xFF { return nil }
        let length = UInt16(data[b + 16]) << 8 | UInt16(data[b + 17])
        guard length >= 19, Int(length) <= data.count else { return nil }
        guard let type = MessageType(rawValue: data[b + 18]) else { return nil }
        let body = Data(data[(b + 19)..<(b + Int(length))])
        return BGPMessage(type: type, length: length, body: body, bytesConsumed: Int(length))
    }
}
