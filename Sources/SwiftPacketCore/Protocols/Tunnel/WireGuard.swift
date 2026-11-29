import Foundation

// MARK: - WireGuard (UDP 51820)

/// A WireGuard message header (types 1–4).
public struct WireGuard: Layer {
    public static let layerType = LayerType.wireGuard

    public enum MessageType: UInt8, Sendable, Hashable {
        case handshakeInitiation = 1
        case handshakeResponse = 2
        case cookieReply = 3
        case transportData = 4
    }

    public let messageType: MessageType
    /// Sender index (types 1, 2) or receiver index (types 3, 4).
    public let index: UInt32
    /// Counter for transport data messages (type 4).
    public let counter: UInt64?

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct WireGuardDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let rawType = try reader.readUInt8()
        guard let messageType = WireGuard.MessageType(rawValue: rawType) else {
            throw DecodingError.invalidValue(field: "WireGuard type", value: UInt64(rawType))
        }
        try reader.skip(3)  // reserved zeros
        let index = try reader.readUInt32LE()
        var counter: UInt64?
        if messageType == .transportData {
            let lo = UInt64(try reader.readUInt32LE())
            let hi = UInt64(try reader.readUInt32LE())
            counter = lo | (hi << 32)
        }
        let layer = WireGuard(messageType: messageType, index: index, counter: counter, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension WireGuard: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
