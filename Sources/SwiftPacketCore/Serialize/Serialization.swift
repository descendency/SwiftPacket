import Foundation

/// Controls automatic fix-ups during serialization.
public struct SerializeOptions: Sendable {
    /// Recompute length fields (IPv4 total length, UDP length, …) from the
    /// actual serialized payload.
    public var fixLengths: Bool
    /// Recompute checksums (IPv4 header, TCP/UDP over the pseudo-header).
    public var computeChecksums: Bool

    public init(fixLengths: Bool = true, computeChecksums: Bool = true) {
        self.fixLengths = fixLengths
        self.computeChecksums = computeChecksums
    }
}

/// A buffer that packets are serialized into, growing from the front.
///
/// Layers serialize inner-first; each prepends its header onto the payload that
/// inner layers have already written, so an outer layer can measure and check
/// what it wraps.
///
/// Free space (headroom) is kept in front of the contents, so prepending a
/// header copies only the header rather than everything serialized so far;
/// the headroom grows geometrically when exhausted (like GoPacket's
/// `PrependBytes`).
public struct SerializeBuffer: Sendable {
    /// `storage[start...]` is the contents; `storage[..<start]` is headroom.
    private var storage: [UInt8]
    private var start: Int

    /// Headroom reserved by ``serializeLayers(_:options:)``: enough for
    /// Ethernet + VLAN + IPv6 + TCP-with-options without regrowing.
    static let defaultHeadroom = 128

    public init() {
        self.init(headroom: 0)
    }

    init(headroom: Int) {
        self.storage = [UInt8](repeating: 0, count: headroom)
        self.start = headroom
    }

    /// The serialized bytes so far (a fresh `Data` whose indices start at 0).
    public var bytes: Data {
        storage.withUnsafeBufferPointer { buffer in
            Data(UnsafeBufferPointer(rebasing: buffer[start...]))
        }
    }

    /// Number of serialized bytes so far — without materializing ``bytes``.
    var count: Int { storage.count - start }

    /// Whether nothing has been serialized yet.
    var isEmpty: Bool { storage.count == start }

    /// Read-only access to the serialized bytes without copying them.
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes { raw in
            try body(UnsafeRawBufferPointer(rebasing: raw[start...]))
        }
    }

    /// Prepends `prefix` to the front of the buffer.
    public mutating func prepend(_ prefix: Data) {
        let length = prefix.count
        guard length > 0 else { return }
        if start < length {
            growHeadroom(toAtLeast: length)
        }
        start -= length
        let offset = start
        storage.withUnsafeMutableBytes { raw in
            prefix.copyBytes(
                to: raw.baseAddress!.advanced(by: offset).assumingMemoryBound(to: UInt8.self),
                count: length)
        }
    }

    /// Appends `suffix` to the end of the buffer.
    public mutating func append(_ suffix: Data) {
        storage.append(contentsOf: suffix)
    }

    private mutating func growHeadroom(toAtLeast needed: Int) {
        // Room for `needed` plus spare headroom for the outer headers still to
        // come; growing by at least the current size keeps repeated prepends
        // amortized O(total bytes).
        let headroom = needed + Swift.max(Self.defaultHeadroom, count)
        var grown = [UInt8]()
        grown.reserveCapacity(headroom + count)
        grown.append(contentsOf: repeatElement(0, count: headroom))
        grown.append(contentsOf: storage[start...])
        storage = grown
        start = headroom
    }
}

/// Cross-layer information made available to each layer while serializing —
/// currently the network addresses needed for transport checksums.
public struct SerializationContext: Sendable {
    let pseudoHeader: PseudoHeaderSource?

    /// An empty context (no network layer available for checksums).
    public init() {
        self.pseudoHeader = nil
    }

    init(pseudoHeader: PseudoHeaderSource?) {
        self.pseudoHeader = pseudoHeader
    }

    /// Derives checksum context by finding the innermost IPv4/IPv6 layer in `layers`.
    public init(layers: [any SerializableLayer]) {
        self.pseudoHeader = Self.enclosingPseudoHeader(in: layers, before: layers.count)
    }

    static func enclosingPseudoHeader(
        in layers: [any SerializableLayer], before index: Int
    ) -> PseudoHeaderSource? {
        guard index > 0 else { return nil }
        for cursor in stride(from: index - 1, through: 0, by: -1) {
            if let source = pseudoHeader(for: layers[cursor]) { return source }
        }
        return nil
    }

    /// The pseudo-header source `layer` provides to the layers it encloses,
    /// if it is an IP layer.
    static func pseudoHeader(for layer: any SerializableLayer) -> PseudoHeaderSource? {
        if let ip = layer as? IPv4 {
            return .ipv4(source: ip.sourceAddress, destination: ip.destinationAddress)
        }
        if let ip = layer as? IPv6 {
            return .ipv6(source: ip.sourceAddress, destination: ip.destinationAddress)
        }
        return nil
    }
}

/// A layer that can serialize itself into bytes.
public protocol SerializableLayer {
    /// Serializes this layer, prepending its bytes onto `buffer` (which already
    /// holds the serialized inner layers).
    func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws
}

/// Errors raised during serialization.
public enum SerializationError: Error, Sendable, Equatable {
    /// A transport checksum was requested but no enclosing IPv4/IPv6 layer was
    /// available to build the pseudo-header.
    case missingNetworkLayerForChecksum
    /// A layer in the packet does not conform to ``SerializableLayer``.
    case layerNotSerializable(LayerType)
}

/// Serializes `layers` (outermost first) into a single byte buffer.
///
/// Each layer receives a ``SerializationContext`` derived from its immediately
/// enclosing IPv4/IPv6 layer, so tunneled packets (VXLAN, GRE, IP-in-IP) compute
/// inner and outer transport checksums against their respective IP headers.
public func serializeLayers(
    _ layers: [any SerializableLayer],
    options: SerializeOptions = SerializeOptions()
) throws -> Data {
    // One forward pass: each layer's context is the innermost IP layer that
    // encloses it (instead of rescanning outward for every layer).
    var contexts: [PseudoHeaderSource?] = []
    contexts.reserveCapacity(layers.count)
    var enclosing: PseudoHeaderSource?
    for layer in layers {
        contexts.append(enclosing)
        if let source = SerializationContext.pseudoHeader(for: layer) { enclosing = source }
    }

    var buffer = SerializeBuffer(headroom: SerializeBuffer.defaultHeadroom)
    for index in stride(from: layers.count - 1, through: 0, by: -1) {
        let context = SerializationContext(pseudoHeader: contexts[index])
        try layers[index].serialize(into: &buffer, context: context, options: options)
    }
    return buffer.bytes
}

extension Packet {
    /// Serializes this packet's layers back into bytes.
    ///
    /// Every layer must conform to ``SerializableLayer``; otherwise
    /// ``SerializationError/layerNotSerializable(_:)`` is thrown. Only the
    /// layers are serialized: capture metadata (``Packet/captureInfo``,
    /// ``Packet/linkType``) is not part of the bytes and is ignored.
    public func serializedData(options: SerializeOptions = SerializeOptions()) throws -> Data {
        let serializable = try layers.map { layer -> any SerializableLayer in
            guard let s = layer as? any SerializableLayer else {
                throw SerializationError.layerNotSerializable(layer.layerType)
            }
            return s
        }
        return try serializeLayers(serializable, options: options)
    }
}
