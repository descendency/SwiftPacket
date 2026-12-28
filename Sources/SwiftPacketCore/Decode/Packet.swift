import Foundation

/// A decoded packet: the original bytes plus the ordered layers extracted from
/// them.
///
/// Decoding never throws — a decoder error becomes a trailing ``DecodeFailure``
/// layer and unrecognized bytes become a trailing ``Payload`` — so a `Packet`
/// always represents as much of the input as could be understood.
///
/// A packet decoded from a ``CapturedPacket`` (``CapturedPacket/decoded(using:)``)
/// keeps its capture metadata — ``captureInfo`` (timestamp, lengths, pcapng
/// interface/comment/direction) and ``linkType`` — so code downstream of the
/// decoder needs nothing else. Packets decoded from bare bytes
/// (``Packet/decode(_:startingAt:using:layerLimit:)``) or built by hand have
/// `nil` metadata.
public struct Packet: Sendable {
    /// The full original bytes the packet was decoded from.
    public let data: Data

    /// The decoded layers, outermost first (link → network → transport → …).
    public let layers: [any Layer]

    /// Capture metadata of the ``CapturedPacket`` this was decoded from, or
    /// `nil` for a packet decoded from bare bytes or built by hand.
    ///
    /// Not part of the wire format: ``serializedData(options:)`` and other
    /// serialization ignore it.
    public let captureInfo: CaptureInfo?

    /// Link-layer type of the ``CapturedPacket`` this was decoded from, or
    /// `nil` for a packet decoded from bare bytes or built by hand.
    public let linkType: LinkType?

    public init(
        data: Data, layers: [any Layer], captureInfo: CaptureInfo? = nil,
        linkType: LinkType? = nil
    ) {
        self.data = data
        self.layers = layers
        self.captureInfo = captureInfo
        self.linkType = linkType
    }

    /// The capture time as exact nanoseconds since the Unix epoch
    /// (``CaptureInfo/timestampNanoseconds``), or `nil` without capture metadata.
    public var timestampNanoseconds: Int64? { captureInfo?.timestampNanoseconds }

    /// The capture time as a `Date` (``CaptureInfo/timestamp``; lossy below
    /// about 120 ns), or `nil` without capture metadata.
    public var timestamp: Date? { captureInfo?.timestamp }

    // MARK: - Accessors

    /// The first layer of the given concrete type, if present.
    public func layer<L: Layer>(_ type: L.Type) -> L? {
        for index in layers.indices {
            if let match = cast(layers[index], to: L.self) { return match }
        }
        return nil
    }

    /// Every layer of the given concrete type, outermost first. Useful for
    /// tunneled or stacked encapsulations (Q-in-Q VLANs, VXLAN, GRE, IP-in-IP).
    public func layers<L: Layer>(ofType type: L.Type) -> [L] {
        layers.compactMap { $0 as? L }
    }

    /// The last (innermost) layer of the given concrete type, if present.
    public func lastLayer<L: Layer>(_ type: L.Type) -> L? {
        for layer in layers.reversed() {
            if let match = cast(layer, to: L.self) { return match }
        }
        return nil
    }

    /// Whether a layer of the given type is present.
    public func contains(_ type: LayerType) -> Bool {
        layers.contains { $0.layerType == type }
    }

    /// The first layer belonging to the given category.
    public func firstLayer(in category: LayerCategory) -> (any Layer)? {
        layers.first { $0.layerType.category == category }
    }

    /// The link-layer layer (Ethernet, loopback, …), if any.
    public var linkLayer: (any Layer)? { firstLayer(in: .link) }
    /// The network-layer layer (IPv4, IPv6, ARP, …), if any.
    public var networkLayer: (any Layer)? { firstLayer(in: .network) }
    /// The transport-layer layer (TCP, UDP, ICMP, …), if any.
    public var transportLayer: (any Layer)? { firstLayer(in: .transport) }
    /// The application-layer layer (DNS, …), if any.
    public var applicationLayer: (any Layer)? { firstLayer(in: .application) }

    /// The trailing opaque payload, if the packet ended in undecoded bytes.
    public var payload: Payload? { layer(Payload.self) }

    /// The decode failure, if decoding stopped on an error.
    public var decodeFailure: DecodeFailure? { layer(DecodeFailure.self) }

    /// The layer type whose decoder failed, if decoding stopped on an error
    /// (``DecodeFailure/failedLayerType``).
    public var failedLayerType: LayerType? { decodeFailure?.failedLayerType }

    /// A compact one-line summary, e.g. `"Ethernet | IPv4 | TCP | Payload"`.
    public var summary: String {
        layers.map { $0.layerType.name }.joined(separator: " | ")
    }
}

extension Packet {
    /// Decodes `data`, beginning by treating it as `first` and following the
    /// chain of decoders in `registry`.
    ///
    /// - Parameter layerLimit: An upper bound on decoded layers, guarding
    ///   against a misbehaving decoder that never consumes bytes. On reaching
    ///   the limit, remaining bytes become a ``Payload``.
    public static func decode(
        _ data: Data,
        startingAt first: LayerType,
        using registry: DecoderRegistry,
        layerLimit: Int = 32
    ) -> Packet {
        Packet(data: data, layers: decodeLayers(data, startingAt: first, using: registry, layerLimit: layerLimit))
    }

    static func decodeLayers(
        _ data: Data, startingAt first: LayerType, using registry: DecoderRegistry, layerLimit: Int
    ) -> [any Layer] {
        var layers: [any Layer] = []
        // Typical stacks are 3–5 layers; one up-front allocation instead of
        // growing 1 → 2 → 4 → 8.
        layers.reserveCapacity(Swift.min(layerLimit, 8))
        // The same walk as `LayerIterator`, written out: it saves the
        // iterator's bookkeeping and its copy of `registry`.
        var type = first
        var current = data
        while layers.count < layerLimit, let decoder = registry.decoder(for: type) {
            let next: NextDecode
            do {
                let result = try decoder.decode(current)
                layers.appendLayer(result.layer)
                next = result.next
            } catch {
                layers.appendLayer(DecodeFailure(unconsumed: current, error: error, failedLayerType: type))
                return layers
            }
            guard case let .next(nextType, rest) = next, !rest.isEmpty else { return layers }
            type =
                nextType.isRoutingRequest
                ? registry.layerType(forRoutingRequestID: nextType.id, payload: rest) : nextType
            current = rest
        }
        // Layer budget exhausted, or no decoder for this type: the rest is
        // opaque bytes.
        if !current.isEmpty { layers.appendLayer(Payload(current)) }
        return layers
    }
}

extension [any Layer] {
    /// Appends `layer` without copying the box that holds it. Use this, not
    /// `append`, on the decode paths.
    ///
    /// A layer is too big to be stored inline in an `any Layer`, so it lives in
    /// a heap box. Given an `append` of a statically known layer type anywhere
    /// in the module, the optimizer rewrites `append` to take the concrete type,
    /// and every call then unwraps its argument and boxes it again: two more
    /// allocations per layer. Those go through `swift_allocBox`, which updates
    /// a process-wide counter whenever the type differs from the last one, so
    /// decoding hardly got faster with more threads. Appending a collection
    /// moves the existing box instead. `packet-bench` prints how decoding
    /// scales with threads.
    @inline(__always)
    mutating func appendLayer(_ layer: any Layer) {
        append(contentsOf: CollectionOfOne(layer))
    }
}

extension CapturedPacket {
    /// Decodes this captured packet into layered form using `registry`.
    ///
    /// The starting layer type is chosen from the packet's ``CapturedPacket/linkType``.
    /// If the registry has no mapping for that link type, the whole packet is
    /// returned as a single opaque ``Payload``. The result carries this
    /// packet's ``info`` and ``linkType`` as ``Packet/captureInfo`` and
    /// ``Packet/linkType``.
    public func decoded(using registry: DecoderRegistry) -> Packet {
        let layers: [any Layer]
        if let first = registry.initialLayerType(for: linkType) {
            layers = Packet.decodeLayers(data, startingAt: first, using: registry, layerLimit: 32)
        } else {
            layers = data.isEmpty ? [] : [Payload(data)]
        }
        return Packet(data: data, layers: layers, captureInfo: info, linkType: linkType)
    }

    /// Recovers a captured packet from a decoded one that still carries its
    /// capture metadata: ``Packet/data`` with ``Packet/captureInfo`` and
    /// ``Packet/linkType``. `nil` when either is missing (a packet decoded
    /// from bare bytes or built by hand).
    public init?(_ packet: Packet) {
        guard let info = packet.captureInfo, let linkType = packet.linkType else { return nil }
        self.init(data: packet.data, info: info, linkType: linkType)
    }
}
