import Foundation

/// A PPP frame (RFC 1661), as carried in PPPoE sessions or over serial links.
public struct PPP: Layer {
    public static let layerType = LayerType.ppp

    /// The PPP protocol number (`0x0021` IPv4, `0x0057` IPv6, `0xC021` LCP, …).
    public let protocolNumber: UInt16
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(protocolNumber: UInt16, payload: Data = Data()) {
        self.protocolNumber = protocolNumber
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(protocolNumber: UInt16, payload: Data, header: Data) {
        self.protocolNumber = protocolNumber
        self.payload = payload
        self.header = header
    }
}

/// Decodes a PPP header: the optional `FF 03` address/control prefix (HDLC
/// framing), then a 1- or 2-byte protocol number (protocol field compression
/// leaves the low bit set in a 1-byte number).
public struct PPPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)

        if try reader.peekUInt8() == 0xFF {
            try reader.skip(2)  // HDLC address/control
        }
        let first = try reader.readUInt8()
        // An odd first byte is a compressed 1-byte protocol number.
        let protocolNumber: UInt16
        if first & 0x01 != 0 {
            protocolNumber = UInt16(first)
        } else {
            protocolNumber = UInt16(first) << 8 | UInt16(try reader.readUInt8())
        }

        let headerLength = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = PPP(
            protocolNumber: protocolNumber,
            payload: payload,
            header: data.prefix(headerLength)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        let next: LayerType
        switch protocolNumber {
        case 0x0021: next = .ipv4
        case 0x0057: next = .ipv6
        case 0x0281: next = .mpls
        default: next = .payload
        }
        return DecodeResult(layer: layer, next: .next(next, payload))
    }
}

// MARK: - Serialization

extension PPP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 2)
        writer.writeUInt16(protocolNumber)
        buffer.prepend(writer.data)
    }
}
