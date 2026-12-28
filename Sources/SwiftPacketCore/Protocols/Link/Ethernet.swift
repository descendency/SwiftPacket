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
        let (destination, source, etherType): (MACAddress, MACAddress, EtherType) = try data.withUnsafeBytes { raw in
            guard raw.count >= 14, let base = raw.baseAddress else {
                throw DecodingError.insufficientBytes(needed: 14, available: raw.count)
            }
            let dst = MACAddress(
                base.load(fromByteOffset: 0, as: UInt8.self),
                base.load(fromByteOffset: 1, as: UInt8.self),
                base.load(fromByteOffset: 2, as: UInt8.self),
                base.load(fromByteOffset: 3, as: UInt8.self),
                base.load(fromByteOffset: 4, as: UInt8.self),
                base.load(fromByteOffset: 5, as: UInt8.self))
            let src = MACAddress(
                base.load(fromByteOffset: 6, as: UInt8.self),
                base.load(fromByteOffset: 7, as: UInt8.self),
                base.load(fromByteOffset: 8, as: UInt8.self),
                base.load(fromByteOffset: 9, as: UInt8.self),
                base.load(fromByteOffset: 10, as: UInt8.self),
                base.load(fromByteOffset: 11, as: UInt8.self))
            let et = EtherType(rawValue: UInt16(bigEndian: base.loadUnaligned(fromByteOffset: 12, as: UInt16.self)))
            return (dst, src, et)
        }
        let payload = data[(data.startIndex + 14)..<data.endIndex]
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
            return (layer, .next(.llc, etherType.lengthFramed(payload)))
        }
        return (layer, routing.etherType(etherType, payload))
    }
}

// MARK: - Serialization

extension EtherType {
    /// Whether the field holds an IEEE 802.3 frame length instead of a type.
    private var isLength: Bool { rawValue <= 1500 }

    /// The part of `payload` an 802.3 length covers: short frames are padded
    /// to the Ethernet minimum, and the length does not count the padding.
    func lengthFramed(_ payload: Data) -> Data {
        isLength ? payload.headSlice(Int(rawValue)) : payload
    }

    /// The value to write in front of `payloadCount` bytes: a type as it is,
    /// an 802.3 length fixed up when `options` ask for it.
    func wireValue(payloadCount: Int, layer: LayerType, options: SerializeOptions) throws -> UInt16 {
        guard isLength, options.fixLengths, payloadCount > 0 else { return rawValue }
        guard payloadCount <= 1500 else {
            throw SerializationError.valueTooLarge(layer, field: "802.3 length")
        }
        return UInt16(payloadCount)
    }
}

extension Ethernet: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let type = try etherType.wireValue(payloadCount: buffer.count, layer: .ethernet, options: options)
        appendTrailer(to: &buffer)
        buffer.prepend(count: 14) { frame in
            // Six bytes each; the source overwrites the last two of the first word.
            frame.store(destination.rawValue << 16, at: 0)
            frame.store(source.rawValue << 16 | UInt64(type), at: 6)
        }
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
