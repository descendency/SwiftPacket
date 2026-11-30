import Foundation

/// A VXLAN header (RFC 7348), carrying an inner Ethernet frame.
public struct VXLAN: Layer {
    public static let layerType = LayerType.vxlan

    /// Whether the VNI field is valid (the I flag).
    public let vniValid: Bool
    /// The 24-bit VXLAN network identifier.
    public let vni: UInt32
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// Creates a VXLAN header for packet crafting / serialization.
    public init(vni: UInt32, vniValid: Bool = true, payload: Data = Data()) {
        self.vniValid = vniValid
        self.vni = vni & 0x00FF_FFFF
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(vniValid: Bool, vni: UInt32, payload: Data, header: Data) {
        self.vniValid = vniValid
        self.vni = vni
        self.payload = payload
        self.header = header
    }
}

/// Decodes the 8-byte VXLAN header and chains to the inner Ethernet frame.
public struct VXLANDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        try reader.skip(3)  // reserved
        let vni = try reader.readUInt24()
        try reader.skip(1)  // reserved

        let payload = reader.readRemaining()
        let layer = VXLAN(
            vniValid: flags & 0x08 != 0,
            vni: vni,
            payload: payload,
            header: data.prefix(8)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.ethernet, payload))
    }
}

// MARK: - Serialization

extension VXLAN: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        // A decoded header replays its bytes, reserved bits included (they
        // have no fields), and has nothing to fix up.
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(vniValid ? 0x08 : 0)
        writer.writeUInt8(0)
        writer.writeUInt8(0)
        writer.writeUInt8(0)
        // The 24-bit VNI, then a reserved byte.
        writer.writeUInt24(vni)
        writer.writeUInt8(0)
        buffer.prepend(writer.data)
    }
}
