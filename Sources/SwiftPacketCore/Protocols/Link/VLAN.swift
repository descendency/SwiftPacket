import Foundation

/// An IEEE 802.1Q VLAN tag (or an 802.1ad service tag — Q-in-Q outer tags
/// simply chain to another ``Dot1Q`` layer).
public struct Dot1Q: Layer {
    public static let layerType = LayerType.vlan

    /// Priority code point (0–7).
    public let priority: UInt8
    /// Drop-eligible indicator.
    public let dropEligible: Bool
    /// VLAN identifier (0–4095).
    public let vlanID: UInt16
    /// The EtherType of the tagged payload.
    public let etherType: EtherType
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(4) }
    public var layerPayload: Data { payload }

    /// Creates an 802.1Q VLAN tag for packet crafting / serialization.
    public init(
        priority: UInt8 = 0,
        dropEligible: Bool = false,
        vlanID: UInt16,
        etherType: EtherType,
        payload: Data = Data()
    ) {
        self.priority = priority
        self.dropEligible = dropEligible
        self.vlanID = vlanID
        self.etherType = etherType
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(
        priority: UInt8, dropEligible: Bool, vlanID: UInt16,
        etherType: EtherType, payload: Data, decodedBytes: Data
    ) {
        self.priority = priority
        self.dropEligible = dropEligible
        self.vlanID = vlanID
        self.etherType = etherType
        self.payload = payload
        self.decodedBytes = decodedBytes
    }

    /// Concrete, non-boxing decode for ``StackDecoder``'s fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (Dot1Q, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (Dot1Q, NextDecode) in
            let tci = try reader.readUInt16()
            let etherType = EtherType(rawValue: try reader.readUInt16())
            let payload = reader.readRemaining(of: data)

            let layer = Dot1Q(
                priority: UInt8(tci >> 13),
                dropEligible: tci & 0x1000 != 0,
                vlanID: tci & 0x0FFF,
                etherType: etherType,
                payload: payload,
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            if etherType.rawValue < 1536 {
                return (layer, .next(.llc, etherType.lengthFramed(payload)))
            }
            return (layer, routing.etherType(etherType, payload))
        }
    }
}

/// Decodes a 4-byte 802.1Q tag and chains to the tagged payload's decoder.
public struct Dot1QDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try Dot1Q.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

// MARK: - Serialization

extension Dot1Q: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 4)
        let tci = (UInt16(priority) << 13) | (dropEligible ? 0x1000 : 0) | (vlanID & 0x0FFF)
        writer.writeUInt16(tci)
        writer.writeUInt16(try etherType.wireValue(payloadCount: buffer.count, layer: .vlan, options: options))
        buffer.prepend(writer.data)
    }
}
