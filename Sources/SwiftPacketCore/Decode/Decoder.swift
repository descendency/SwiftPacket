import Foundation

/// What to decode after a layer: either nothing more, or another layer type
/// applied to the remaining bytes.
///
/// Instead of naming a fixed layer type, a decoder can ask the decode driver
/// to *route* its payload through the ``DecoderRegistry``'s tables with
/// ``etherType(_:_:)``, ``ipProtocol(_:_:)``,
/// ``udpPorts(source:destination:_:)``, or ``tcpPorts(source:destination:_:)``.
/// The built-in decoders do this for every EtherType, IP protocol, and port
/// hand-off, which is what makes routes added to a registry take effect.
///
/// A routing request is carried as ``next(_:_:)`` with a placeholder layer
/// type for which ``LayerType/isRoutingRequest`` is `true`; the drivers
/// resolve it before decoding further. (It is not a separate case so that
/// `NextDecode` keeps its compact two-case layout, which the hot decode loops
/// depend on.) When calling a decoder directly, use ``resolved(using:)`` to
/// get the concrete layer type.
public enum NextDecode: Sendable {
    /// This layer is terminal; decoding stops.
    case done
    /// Decode `bytes` as `type` next. `type` may be a routing request (see
    /// ``LayerType/isRoutingRequest``).
    case next(LayerType, Data)
}

/// The product of decoding one layer: the layer itself, and what comes next.
public struct DecodeResult: Sendable {
    public let layer: any Layer
    public let next: NextDecode

    public init(layer: any Layer, next: NextDecode) {
        self.layer = layer
        self.next = next
    }
}

/// Decodes one layer from a byte buffer.
///
/// A decoder handles exactly its own layer and, via ``DecodeResult/next``,
/// names the layer type of whatever follows. The packet driver
/// (``Packet/decode(_:startingAt:using:layerLimit:)``) chains decoders together;
/// individual decoders never recurse.
public protocol LayerDecoder: Sendable {
    func decode(_ data: Data) throws -> DecodeResult
}

/// Maps layer types to their decoders, link types to the first layer type to
/// decode, and EtherTypes, IP protocol numbers, and UDP/TCP ports (plus
/// payload sniffers) to the layer type that follows.
///
/// A value type with no global mutable state: build one, register decoders
/// and routes, pass it to decoding. Copies are independent, so customizing a
/// copy of ``standard`` never affects ``standard`` itself.
///
/// Every registry, including an empty one, starts with the standard routing
/// tables; ``standard`` additionally registers a decoder for every built-in
/// layer type. See <doc:ExtendingDecoding> for adding a protocol.
public struct DecoderRegistry: Sendable {
    /// Everything that differs from the base registry (``standard``, or an
    /// empty one), or `nil` when nothing does.
    ///
    /// One optional reference, so that copying ``standard`` touches no
    /// reference count: `Packet.decode(…, using: .standard)` copies it for
    /// every packet, and counts shared by all threads would keep them from
    /// decoding in parallel. A customized registry costs one retain.
    private var customizations: Customizations?
    /// Whether layer and link types without a customization have the
    /// standard decoder and mapping, or none.
    private let includesStandardDecoders: Bool
    /// Tracks whether the decoders for the layer types ``StackDecoder``
    /// handles inline are the built-in ones, so it can bypass dictionary
    /// lookup and boxing for those layers without silently ignoring a custom
    /// override. Registering a decoder for any *other* type (a new protocol,
    /// or a replacement DNS decoder) keeps the fast path.
    private(set) var usesStandardFastPath: Bool
    /// Which routing tables differ from the standard ones; the rest are
    /// resolved by static switches.
    var customizedRoutes: CustomizedRoutes = []

    /// Select which application decoders can run. Excluded layers become
    /// opaque payloads. Link, network (including tunnels) and transport
    /// processing are unchanged. A selection applies to custom layers too.
    public enum ApplicationDecoding: Sendable {
        case all
        case none
        case only(Set<LayerType>)
        case excluding(Set<LayerType>)

        fileprivate func allows(_ type: LayerType) -> Bool {
            switch self {
            case .all: return true
            case .none: return false
            case .only(let types): return types.contains(type)
            case .excluding(let types): return !types.contains(type)
            }
        }
    }

    // Resolve the standard sniffer policy once, outside the packet loop.
    private(set) var inspectTCPForTLS = true
    private(set) var inspectUDPForSecurity = true
    public private(set) var applications: ApplicationDecoding = .all

    /// Returns a copy with a replacement selection. The original registry,
    /// its routes and decoder registrations remain intact. Custom sniffers
    /// retain their precedence even if the selected decoder is disabled.
    ///
    /// Use `.none` for flow tracking or stream-only processing, or
    /// `.excluding([.tls])` to defer TLS to reassembly while keeping DNS,
    /// QUIC and other packet applications.
    public func selectingApplications(_ selection: ApplicationDecoding) -> Self {
        var result = self
        result.applications = selection
        result.inspectTCPForTLS = selection.allows(.tls)
        result.inspectUDPForSecurity = selection.allows(.quic) || selection.allows(.dtls)
        return result
    }

    /// Immutable, like ``RouteStorage``: a mutation builds a new instance.
    private final class Customizations: Sendable {
        let decoders: [LayerType: any LayerDecoder]
        let linkMapping: [LinkType: LayerType]
        let routes: RouteStorage

        init(
            decoders: [LayerType: any LayerDecoder], linkMapping: [LinkType: LayerType], routes: RouteStorage
        ) {
            self.decoders = decoders
            self.linkMapping = linkMapping
            self.routes = routes
        }
    }

    public init() {
        self.init(includingStandardDecoders: false)
    }

    init(includingStandardDecoders: Bool) {
        self.includesStandardDecoders = includingStandardDecoders
        self.usesStandardFastPath = includingStandardDecoders
    }

    private mutating func customize(
        decoders: [LayerType: any LayerDecoder]? = nil, linkMapping: [LinkType: LayerType]? = nil,
        routes: RouteStorage? = nil
    ) {
        customizations = Customizations(
            decoders: decoders ?? customizations?.decoders ?? [:],
            linkMapping: linkMapping ?? customizations?.linkMapping ?? [:],
            routes: routes ?? routeStorage)
    }

    /// The routing tables. Read them only where ``customizedRoutes`` says they
    /// differ from the standard ones.
    var routeStorage: RouteStorage {
        get { customizations?.routes ?? .standard }
        set { customize(routes: newValue) }
    }

    /// Registers `decoder` as the handler for `type`, replacing any existing
    /// decoder for it.
    public mutating func register(_ type: LayerType, decoder: any LayerDecoder) {
        var decoders = customizations?.decoders ?? [:]
        decoders[type] = decoder
        customize(decoders: decoders)
        if StackDecoder.decodesInline(type) {
            usesStandardFastPath = false
        }
    }

    /// Declares that captures with link type `link` begin decoding as `type`.
    public mutating func mapLink(_ link: LinkType, to type: LayerType) {
        var linkMapping = customizations?.linkMapping ?? [:]
        linkMapping[link] = type
        customize(linkMapping: linkMapping)
    }

    /// The decoder for `type`, if registered and enabled.
    public func decoder(for type: LayerType) -> (any LayerDecoder)? {
        if type.category == .application && !applications.allows(type) { return nil }
        if let customizations, let decoder = customizations.decoders[type] { return decoder }
        return includesStandardDecoders ? StandardDecoders.decoder(for: type) : nil
    }

    /// Every layer type with a registered decoder (unordered).
    var registeredLayerTypes: [LayerType] {
        let standard = includesStandardDecoders ? StandardDecoders.layerTypes : []
        return Array(Set(standard).union(customizations?.decoders.keys.map { $0 } ?? []))
    }

    /// The first layer type to decode for `link`, if a mapping exists.
    public func initialLayerType(for link: LinkType) -> LayerType? {
        if let customizations, let type = customizations.linkMapping[link] { return type }
        return includesStandardDecoders ? StandardDecoders.initialLayerType(for: link) : nil
    }

    /// An empty registry that decodes everything as opaque ``Payload``.
    public static let empty = DecoderRegistry()
}
