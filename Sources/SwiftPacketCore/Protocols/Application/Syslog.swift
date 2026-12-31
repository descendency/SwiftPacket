import Foundation

// MARK: - Syslog (RFC 3164 / RFC 5424, UDP 514)

public struct Syslog: Layer {
    public static let layerType = LayerType.syslog

    public let priority: UInt8?
    public var facility: UInt8? { priority.map { $0 >> 3 } }
    public var severity: UInt8? { priority.map { $0 & 0x07 } }
    public let message: String

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct SyslogDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        guard !data.isEmpty else { throw DecodingError.insufficientBytes(needed: 1, available: 0) }
        let raw = String(decoding: data, as: UTF8.self)
        var priority: UInt8?
        var message = raw
        if raw.hasPrefix("<"), let close = raw.firstIndex(of: ">") {
            let numStr = raw[raw.index(after: raw.startIndex)..<close]
            if numStr.count <= 3, numStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                let val = UInt8(numStr), val <= 191  // facility 23, severity 7
            {
                priority = val
                message = String(raw[raw.index(after: close)...])
            }
        }
        let layer = Syslog(priority: priority, message: message, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

/// Finds syslog messages in a TCP or TLS stream (RFC 6587 §3.4, RFC 5425 §4.3).
public enum SyslogTCPFramer {
    public enum Framing: Sendable, Hashable {
        /// The length in decimal and a space come before the message.
        case octetCounting
        /// A line feed or a zero byte ends the message.
        case nonTransparent
    }

    public enum FrameResult: Sendable {
        /// Not enough bytes yet for the whole message.
        case incomplete
        case malformed
        case message(Syslog, framing: Framing, bytesConsumed: Int)
    }

    /// Reads the message at the start of a reassembled stream. A length counts as one
    /// only if a `<` follows, because old senders may start a line with a number.
    public static func parse(_ data: Data, maxLength: Int = 1024 * 1024) -> FrameResult {
        guard let first = data.first else { return .incomplete }
        if 0x31...0x39 ~= first {
            let digits = data.prefix(8).prefix { 0x30...0x39 ~= $0 }
            let rest = data[digits.endIndex...].prefix(2)
            if digits.count < 8 {
                if rest.isEmpty || rest.elementsEqual([0x20]) { return .incomplete }
                if rest.elementsEqual([0x20, 0x3C]) {
                    let length = digits.reduce(0) { $0 * 10 + Int($1 - 0x30) }
                    guard length <= maxLength else { return .malformed }
                    let start = digits.endIndex + 1
                    guard data.endIndex - start >= length else { return .incomplete }
                    return message(data[start..<(start + length)], .octetCounting, digits.count + 1 + length)
                }
            }
        }
        guard let end = data.prefix(maxLength + 1).firstIndex(where: { $0 == 0x0A || $0 == 0 }) else {
            return data.count <= maxLength ? .incomplete : .malformed
        }
        return message(data[..<end], .nonTransparent, end - data.startIndex + 1)
    }

    private static func message(_ bytes: Data, _ framing: Framing, _ consumed: Int) -> FrameResult {
        // An empty line has no priority and no text.
        let layer = (try? SyslogDecoder().decode(Data(bytes)).layer as? Syslog) ?? Syslog(priority: nil, message: "", bytes: Data())
        return .message(layer, framing: framing, bytesConsumed: consumed)
    }
}

// MARK: - Serialization

extension Syslog: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
