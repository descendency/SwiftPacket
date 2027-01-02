import Foundation

/// The header of an FDDI frame (ANSI X3.139), the optical ring network of the
/// 1990s, as in captures with ``LinkType/fddi``.
public struct FDDI: Layer {
    public static let layerType = LayerType.fddi

    /// Tells frames with data (`0x50` to `0x57`) from those that manage the ring.
    public let frameControl: UInt8
    public let destination: MACAddress
    public let source: MACAddress
    public let payload: Data

    public var layerPayload: Data { payload }
    public var layerContents: Data { Data([frameControl] + destination.bytes + source.bytes) }

    /// Whether an 802.2 LLC header follows.
    public var carriesLLC: Bool { frameControl & 0xF0 == 0x50 }

    public init(frameControl: UInt8 = 0x50, destination: MACAddress, source: MACAddress, payload: Data = Data()) {
        self.frameControl = frameControl
        self.destination = destination
        self.source = source
        self.payload = payload
    }
}

/// Decodes the 13 bytes of an FDDI header and chains to ``LLC``.
public struct FDDIDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let control = try reader.readUInt8()
        let destination = try reader.readMACAddress()
        let source = try reader.readMACAddress()
        let payload = reader.readRemaining()
        let layer = FDDI(frameControl: control, destination: destination, source: source, payload: payload)
        guard !payload.isEmpty else { return DecodeResult(layer: layer, next: .done) }
        return DecodeResult(layer: layer, next: .next(layer.carriesLLC ? .llc : .payload, payload))
    }
}

extension FDDI: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
