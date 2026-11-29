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
        for layer in layers {
            if let match = layer as? L { return match }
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
            if let match = layer as? L { return match }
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
        var iterator = LayerIterator(data: data, first: first, registry: registry, limit: layerLimit)
        while let layer = iterator.next() {
            layers.append(layer)
        }
        return layers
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
