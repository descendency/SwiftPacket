import Foundation

/// A BSD loopback / null encapsulation header: a 4-byte address family.
public struct Loopback: Layer {
    public static let layerType = LayerType.loopback

    /// The address family value (e.g. `AF_INET` = 2).
    public let family: UInt32
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(4) }
    public var layerPayload: Data { payload }

    /// Creates a BSD loopback header for packet crafting / serialization.
    public init(family: UInt32, payload: Data = Data()) {
        self.family = family
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(family: UInt32, payload: Data, decodedBytes: Data) {
        self.family = family
        self.payload = payload
        self.decodedBytes = decodedBytes
    }
}

/// Decodes the 4-byte BSD loopback header.
///
/// `DLT_NULL` stores the family in host byte order and `DLT_LOOP` in network
/// order; rather than depend on which we're given, this reads both
/// interpretations and prefers whichever is a recognized address family.
public struct LoopbackDecoder: LayerDecoder {
    public init() {}

    // Address families that mean "IPv6" across the BSDs, macOS, and Linux.
    fileprivate static let ipv6Families: Set<UInt32> = [30, 28, 24, 10, 23]

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try Loopback.decodeValue(data)
        return DecodeResult(layer: layer, next: next)
    }

    fileprivate static func isRecognized(_ family: UInt32) -> Bool {
        family == 2 || ipv6Families.contains(family)
    }

    static func nextLayerType(for family: UInt32) -> LayerType {
        if family == 2 { return .ipv4 }
        if ipv6Families.contains(family) { return .ipv6 }
        return .payload
    }
}

extension Loopback {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue(_ data: Data) throws -> (Loopback, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (Loopback, NextDecode) in
            let networkOrder = try reader.readUInt32()
            let hostOrder = networkOrder.byteSwapped

            let family: UInt32
            if LoopbackDecoder.isRecognized(hostOrder) {
                family = hostOrder
            } else if LoopbackDecoder.isRecognized(networkOrder) {
                family = networkOrder
            } else {
                family = hostOrder  // best effort; likely maps to Payload below
            }

            let payload = reader.readRemaining(of: data)
            let layer = Loopback(family: family, payload: payload, decodedBytes: data)

            if payload.isEmpty {
                return (layer, .done)
            }
            return (layer, .next(LoopbackDecoder.nextLayerType(for: family), payload))
        }
    }
}

// MARK: - Serialization

extension Loopback: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 4)
        writer.writeUInt32LE(family)
        buffer.prepend(writer.data)
    }
}
