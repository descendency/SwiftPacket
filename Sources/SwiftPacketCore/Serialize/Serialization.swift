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

    /// Headroom kept in front of the innermost layer: enough for Ethernet +
    /// VLAN + IPv6 + TCP-with-options without regrowing.
    private static let defaultHeadroom = 128

    public init() {
        self.storage = []
        self.start = 0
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
        guard !prefix.isEmpty else { return }
        prepend(count: prefix.count) { contents in
            prefix.withUnsafeBytes { contents.copyMemory(from: $0) }
        }
    }

    /// Prepends `length` bytes, which `write` must all set. It gets the whole
    /// contents, starting with the new bytes, so that a header can be written
    /// in place and then summed together with what it wraps.
    mutating func prepend(count length: Int, _ write: (UnsafeMutableRawBufferPointer) -> Void) {
        if start < length {
            growHeadroom(toAtLeast: length)
        }
        start -= length
        let offset = start
        storage.withUnsafeMutableBytes { raw in
            write(UnsafeMutableRawBufferPointer(rebasing: raw[offset...]))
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
        var grown = [UInt8](repeating: 0, count: headroom + count)
        grown.withUnsafeMutableBytes { raw in
            withUnsafeBytes { UnsafeMutableRawBufferPointer(rebasing: raw[headroom...]).copyMemory(from: $0) }
        }
        storage = grown
        start = headroom
    }
}

extension UnsafeMutableRawBufferPointer {
    /// Writes `value` in network byte order at `offset`.
    func store(_ value: some FixedWidthInteger, at offset: Int) {
        storeBytes(of: value.bigEndian, toByteOffset: offset, as: type(of: value))
    }

    /// Writes header options at `offset`, and zeros after them up to `end`.
    func storeOptions(_ options: Data, at offset: Int, paddedTo end: Int) {
        guard end > offset else { return }
        let field = UnsafeMutableRawBufferPointer(rebasing: self[offset..<end])
        options.withUnsafeBytes { field.copyMemory(from: $0) }
        for index in options.count..<field.count { field[index] = 0 }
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
        var enclosing: PseudoHeaderSource?
        for layer in layers.prefix(index) { advance(&enclosing, past: layer) }
        return enclosing
    }

    /// Updates `enclosing` to what the layers inside `layer` need for their
    /// checksums.
    static func advance(_ enclosing: inout PseudoHeaderSource?, past layer: any SerializableLayer) {
        guard changesPseudoHeader(layer) else { return }
        if let source = pseudoHeader(for: layer) {
            enclosing = source
        } else if case let .ipv6(source, _) = enclosing,
            let final = (layer as? IPv6Routing)?.finalDestination
        {
            enclosing = .ipv6(source: source, destination: final)
        }
    }

    /// Whether ``advance(_:past:)`` does anything for `layer`.
    static func changesPseudoHeader(_ layer: any SerializableLayer) -> Bool {
        let type = type(of: layer)
        return type == IPv4.self || type == IPv6.self || type == IPv6Routing.self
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
    /// A layer has more data than one of its header fields can describe.
    case valueTooLarge(LayerType, field: String)
}

extension FixedWidthInteger {
    /// `value` for the header field `field`, or an error if it does not fit.
    init(fitting value: Int, field: String, of layer: LayerType) throws {
        guard let exact = Self(exactly: value) else {
            throw SerializationError.valueTooLarge(layer, field: field)
        }
        self = exact
    }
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
    var buffer = SerializeBuffer()
    var enclosing = SerializationContext.enclosingPseudoHeader(in: layers, before: layers.count)
    for index in layers.indices.reversed() {
        // Only an IP layer (or a routing header) changes what encloses the
        // layers inside it.
        if SerializationContext.changesPseudoHeader(layers[index]) {
            enclosing = SerializationContext.enclosingPseudoHeader(in: layers, before: index)
        }
        let context = SerializationContext(pseudoHeader: enclosing)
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
