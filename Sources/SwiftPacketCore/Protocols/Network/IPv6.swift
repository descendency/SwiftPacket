import Foundation

/// An IPv6 packet header (RFC 8200), fixed 40-byte form.
public struct IPv6: Layer {
    public static let layerType = LayerType.ipv6

    public let version: UInt8
    public let trafficClass: UInt8
    public let flowLabel: UInt32
    public let payloadLength: Int
    public let nextHeader: IPProtocol
    public let hopLimit: UInt8
    public let sourceAddress: IPv6Address
    public let destinationAddress: IPv6Address
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(40) }
    public var layerPayload: Data { payload }

    /// Creates an IPv6 header for packet crafting / serialization.
    public init(
        version: UInt8 = 6,
        trafficClass: UInt8 = 0,
        flowLabel: UInt32 = 0,
        payloadLength: Int = 0,
        nextHeader: IPProtocol,
        hopLimit: UInt8 = 64,
        sourceAddress: IPv6Address,
        destinationAddress: IPv6Address,
        payload: Data = Data()
    ) {
        self.version = version
        self.trafficClass = trafficClass
        self.flowLabel = flowLabel
        self.payloadLength = payloadLength
        self.nextHeader = nextHeader
        self.hopLimit = hopLimit
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(
        version: UInt8, trafficClass: UInt8, flowLabel: UInt32, payloadLength: Int,
        nextHeader: IPProtocol, hopLimit: UInt8, sourceAddress: IPv6Address,
        destinationAddress: IPv6Address, payload: Data, decodedBytes: Data
    ) {
        self.version = version
        self.trafficClass = trafficClass
        self.flowLabel = flowLabel
        self.payloadLength = payloadLength
        self.nextHeader = nextHeader
        self.hopLimit = hopLimit
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
        self.payload = payload
        self.decodedBytes = decodedBytes
    }
}

/// Decodes the fixed 40-byte IPv6 header and chains into extension headers
/// (Hop-by-Hop, Routing, Fragment, Destination Options) and L4 transports.
public struct IPv6Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try IPv6.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

extension IPv6 {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (IPv6, NextDecode) {
        let (version, trafficClass, flowLabel, payloadLength, nextHeader, hopLimit, source, destination):
            (UInt8, UInt8, UInt32, Int, IPProtocol, UInt8, IPv6Address, IPv6Address) =
            try data.withUnsafeBytes { raw in
                guard raw.count >= 40, let base = raw.baseAddress else {
                    if raw.count >= 4 {
                        let v = UInt8(UInt32(bigEndian: raw.loadUnaligned(as: UInt32.self)) >> 28)
                        if v != 6 { throw DecodingError.invalidValue(field: "IP version", value: UInt64(v)) }
                    }
                    throw DecodingError.insufficientBytes(needed: 40, available: raw.count)
                }
                let word = UInt32(bigEndian: base.loadUnaligned(fromByteOffset: 0, as: UInt32.self))
                let version = UInt8(word >> 28)
                guard version == 6 else {
                    throw DecodingError.invalidValue(field: "IP version", value: UInt64(version))
                }
                let trafficClass = UInt8((word >> 20) & 0xFF)
                let flowLabel = word & 0x000F_FFFF
                let payloadLength = Int(UInt16(bigEndian: base.loadUnaligned(fromByteOffset: 4, as: UInt16.self)))
                let nextHeader = IPProtocol(rawValue: base.load(fromByteOffset: 6, as: UInt8.self))
                let hopLimit = base.load(fromByteOffset: 7, as: UInt8.self)
                let source = IPv6Address(
                    high: UInt64(bigEndian: base.loadUnaligned(fromByteOffset: 8, as: UInt64.self)),
                    low: UInt64(bigEndian: base.loadUnaligned(fromByteOffset: 16, as: UInt64.self)))
                let destination = IPv6Address(
                    high: UInt64(bigEndian: base.loadUnaligned(fromByteOffset: 24, as: UInt64.self)),
                    low: UInt64(bigEndian: base.loadUnaligned(fromByteOffset: 32, as: UInt64.self)))
                return (version, trafficClass, flowLabel, payloadLength, nextHeader, hopLimit, source, destination)
            }

        let base = data.startIndex
        let available = data.count
        let declaredEnd = 40 + payloadLength
        // Clamp to declared payload length so trailing link padding is stripped.
        // Only a jumbogram (payloadLength == 0 with Hop-by-Hop) runs to `available`.
        let isPossibleJumbogram = (payloadLength == 0 && nextHeader == .hopByHop)
        let end = (!isPossibleJumbogram && declaredEnd <= available) ? declaredEnd : available
        let payload = data[(base + 40)..<(base + end)]

        let layer = IPv6(
            version: version,
            trafficClass: trafficClass,
            flowLabel: flowLabel,
            payloadLength: payloadLength,
            nextHeader: nextHeader,
            hopLimit: hopLimit,
            sourceAddress: source,
            destinationAddress: destination,
            payload: payload,
            decodedBytes: data
        )

        // Bytes after "no next header" have no route, so they become payload.
        if payload.isEmpty {
            return (layer, .done)
        }
        return (layer, routing.ipProtocol(nextHeader, payload))
    }
}

// MARK: - Serialization

extension IPv6: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let length = options.fixLengths ? buffer.count : payloadLength
        let lengthField = try UInt16(fitting: length, field: "payload length", of: .ipv6)
        buffer.prepend(count: 40) { packet in
            let word = (UInt32(version) << 28) | (UInt32(trafficClass) << 20) | (flowLabel & 0x000F_FFFF)
            packet.store(word, at: 0)
            packet.store(lengthField, at: 4)
            packet[6] = nextHeader.rawValue
            packet[7] = hopLimit
            packet.store(sourceAddress.high, at: 8)
            packet.store(sourceAddress.low, at: 16)
            packet.store(destinationAddress.high, at: 24)
            packet.store(destinationAddress.low, at: 32)
        }
    }
}

extension IPv6 {
    /// How many bytes of the payload the header announces but the capture lacks.
    package var uncapturedBytes: Int { max(0, Int(payloadLength) - payload.count) }
}
