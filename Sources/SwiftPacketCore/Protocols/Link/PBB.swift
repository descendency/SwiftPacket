import Foundation

/// The service tag of a provider backbone bridge (802.1ah, "MAC-in-MAC",
/// EtherType `0x88E7`). A whole Ethernet frame of the customer follows.
public struct PBB: Layer {
    public static let layerType = LayerType.pbb

    /// Priority code point (0–7).
    public let priority: UInt8
    public let isDropEligible: Bool
    /// The addresses of the customer's frame have no meaning.
    public let usesCustomerAddress: Bool
    /// The 24-bit number of the service.
    public let serviceID: UInt32
    public let payload: Data

    private let reserved: UInt8
    public var layerPayload: Data { payload }
    public var layerContents: Data { Data(header) }

    public init(
        priority: UInt8 = 0, isDropEligible: Bool = false, usesCustomerAddress: Bool = false,
        serviceID: UInt32, payload: Data = Data()
    ) {
        let flags = (isDropEligible ? 0x10 : 0) | (usesCustomerAddress ? 0x08 : 0)
        self.init(flags: (priority & 7) << 5 | UInt8(flags), serviceID: serviceID & 0xFF_FFFF, payload: payload)
    }

    fileprivate init(flags: UInt8, serviceID: UInt32, payload: Data) {
        priority = flags >> 5
        isDropEligible = flags & 0x10 != 0
        usesCustomerAddress = flags & 0x08 != 0
        reserved = flags & 0x07
        self.serviceID = serviceID
        self.payload = payload
    }

    fileprivate var header: [UInt8] {
        let flags = priority << 5 | (isDropEligible ? 0x10 : 0) | (usesCustomerAddress ? 0x08 : 0) | reserved
        return [flags, UInt8(serviceID >> 16), UInt8(serviceID >> 8 & 0xFF), UInt8(serviceID & 0xFF)]
    }
}

/// Decodes the four bytes of a service tag and chains to the customer's frame.
/// Frames can be nested as deep as the decoder's limit of layers allows.
public struct PBBDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        let service = try reader.readUInt24()
        let payload = reader.readRemaining()
        let layer = PBB(flags: flags, serviceID: service, payload: payload)
        return DecodeResult(layer: layer, next: payload.isEmpty ? .done : .next(.ethernet, payload))
    }
}

extension PBB: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(Data(header))
    }
}
