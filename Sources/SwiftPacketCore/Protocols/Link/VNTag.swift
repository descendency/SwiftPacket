import Foundation

/// A Cisco VN-Tag (EtherType `0x8926`), which a switch and its fabric
/// extenders put in front of a frame's own EtherType to name the virtual ports
/// it passes between.
public struct VNTag: Layer {
    public static let layerType = LayerType.vnTag

    /// The frame goes from the switch to the extender.
    public let isFromSwitch: Bool
    /// ``destinationInterface`` names a list of ports, not one.
    public let isPointer: Bool
    public let destinationInterface: UInt16
    /// The frame came from the same extender that it goes back to.
    public let isLooped: Bool
    public let version: UInt8
    public let sourceInterface: UInt16
    /// The EtherType of the tagged payload.
    public let etherType: EtherType
    public let payload: Data

    public var layerPayload: Data { payload }
    public var layerContents: Data { Data(header) }

    public init(
        isFromSwitch: Bool = false, isPointer: Bool = false, destinationInterface: UInt16,
        isLooped: Bool = false, version: UInt8 = 0, sourceInterface: UInt16,
        etherType: EtherType, payload: Data = Data()
    ) {
        self.isFromSwitch = isFromSwitch
        self.isPointer = isPointer
        self.destinationInterface = destinationInterface & 0x3FFF
        self.isLooped = isLooped
        self.version = version & 3
        self.sourceInterface = sourceInterface & 0x0FFF
        self.etherType = etherType
        self.payload = payload
    }

    fileprivate var header: [UInt8] {
        let first = (isFromSwitch ? 0x8000 : 0) | (isPointer ? 0x4000 : 0) | destinationInterface
        let second = (isLooped ? 0x8000 : 0) | UInt16(version) << 12 | sourceInterface
        return [first, second, etherType.rawValue].flatMap { [UInt8($0 >> 8), UInt8($0 & 0xFF)] }
    }
}

/// Decodes a VN-Tag and chains to the tagged payload's decoder.
public struct VNTagDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let first = try reader.readUInt16()
        let second = try reader.readUInt16()
        let etherType = EtherType(rawValue: try reader.readUInt16())
        let payload = reader.readRemaining()
        let layer = VNTag(
            isFromSwitch: first & 0x8000 != 0, isPointer: first & 0x4000 != 0,
            destinationInterface: first, isLooped: second & 0x8000 != 0,
            version: UInt8(second >> 12 & 3), sourceInterface: second,
            etherType: etherType, payload: payload)
        guard !payload.isEmpty else { return DecodeResult(layer: layer, next: .done) }
        if etherType.rawValue < 1536 {
            return DecodeResult(layer: layer, next: .next(.llc, etherType.lengthFramed(payload)))
        }
        return DecodeResult(layer: layer, next: .etherType(etherType, payload))
    }
}

extension VNTag: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(Data(header))
    }
}
