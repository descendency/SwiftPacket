import Foundation

/// An EtherIP header (RFC 3378): Ethernet frames tunneled directly in IP
/// (protocol 97).
public struct EtherIP: Layer {
    public static let layerType = LayerType.etherIP

    public let version: UInt8
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(version: UInt8 = 3, payload: Data = Data()) {
        self.version = version
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(version: UInt8, payload: Data, header: Data) {
        self.version = version
        self.payload = payload
        self.header = header
    }
}

/// Decodes the 2-byte EtherIP header and chains to the inner Ethernet frame.
public struct EtherIPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let versionByte = try reader.readUInt8()
        try reader.skip(1)  // reserved

        let payload = reader.readRemaining()
        let layer = EtherIP(
            version: versionByte >> 4,
            payload: payload,
            header: data.prefix(2)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.ethernet, payload))
    }
}

// MARK: - Serialization

extension EtherIP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        // A decoded header replays its bytes, reserved bits included (they
        // have no fields), and has nothing to fix up.
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 2)
        writer.writeUInt8((version & 0x0F) << 4)
        writer.writeUInt8(0)
        buffer.prepend(writer.data)
    }
}
