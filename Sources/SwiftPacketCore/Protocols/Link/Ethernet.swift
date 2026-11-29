import Foundation

/// An IEEE 802.3 / Ethernet II frame header.
public struct Ethernet: Layer {
    public static let layerType = LayerType.ethernet

    public let destination: MACAddress
    public let source: MACAddress
    public let etherType: EtherType
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(14) }
    public var layerPayload: Data { payload }

    /// Creates an Ethernet II header for packet crafting / serialization.
    public init(
        destination: MACAddress,
        source: MACAddress,
        etherType: EtherType,
        payload: Data = Data()
    ) {
        self.destination = destination
        self.source = source
        self.etherType = etherType
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(
        destination: MACAddress, source: MACAddress, etherType: EtherType,
        payload: Data, decodedBytes: Data
    ) {
        self.destination = destination
        self.source = source
        self.etherType = etherType
        self.payload = payload
        self.decodedBytes = decodedBytes
    }
}

/// Decodes an Ethernet II frame header (14 bytes).
///
/// A type field below 1536 (0x0600) is an IEEE 802.3 length, not an EtherType;
/// such frames carry an 802.2 LLC header and chain to the ``LLC`` decoder.
public struct EthernetDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try Ethernet.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

extension Ethernet {
    /// Decodes an Ethernet frame into a concrete value plus what to decode
    /// next, without boxing — the ``StackDecoder`` fast path. ``EthernetDecoder``
    /// wraps this for the general (boxed) decode chain.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (Ethernet, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (Ethernet, NextDecode) in
            let destination = try reader.readMACAddress()
            let source = try reader.readMACAddress()
            let etherType = EtherType(rawValue: try reader.readUInt16())
            let payload = reader.readRemaining(of: data)

            let layer = Ethernet(
                destination: destination,
                source: source,
                etherType: etherType,
                payload: payload,
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            // A type field below 1536 is an 802.3 length, not an EtherType.
            if etherType.rawValue < 1536 {
                return (layer, .next(.llc, payload))
            }
            return (layer, routing.etherType(etherType, payload))
        }
    }
}

// MARK: - Serialization

extension Ethernet: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter()
        writer.writeMACAddress(destination)
        writer.writeMACAddress(source)
        writer.writeUInt16(etherType.rawValue)
        appendTrailer(to: &buffer)
        buffer.prepend(writer.data)
    }

    /// Re-attaches a decoded frame's trailing bytes (minimum-length padding,
    /// an FCS) that no inner layer accounts for: when the inner layers
    /// serialized to a strict prefix of the decoded payload, the rest of that
    /// payload is appended, so decode → serialize reproduces the frame.
    private func appendTrailer(to buffer: inout SerializeBuffer) {
        let innerCount = buffer.count
        guard !decodedBytes.isEmpty, innerCount < payload.count else { return }
        let matches = buffer.withUnsafeBytes { inner in
            payload.withUnsafeBytes { decoded in
                innerCount == 0 || memcmp(inner.baseAddress!, decoded.baseAddress!, innerCount) == 0
            }
        }
        if matches {
            buffer.append(payload.suffix(from: payload.startIndex + innerCount))
        }
    }
}
