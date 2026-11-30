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
    private var decoders: [LayerType: any LayerDecoder]
    private var linkMapping: [LinkType: LayerType]
    /// Tracks whether the decoders for the layer types ``StackDecoder``
    /// handles inline are the built-in ones, so it can bypass dictionary
    /// lookup and boxing for those layers without silently ignoring a custom
    /// override. Registering a decoder for any *other* type (a new protocol,
    /// or a replacement DNS decoder) keeps the fast path.
    var usesStandardFastPath: Bool
    /// The routing tables (shared, immutable; replaced on mutation).
    var routeStorage: RouteStorage
    /// Which tables differ from the standard ones; the rest are resolved by
    /// static switches.
    var customizedRoutes: CustomizedRoutes

    public init() {
        self.decoders = [:]
        self.linkMapping = [:]
        self.usesStandardFastPath = false
        self.routeStorage = .standard
        self.customizedRoutes = []
    }

    /// Registers `decoder` as the handler for `type`, replacing any existing
    /// decoder for it.
    public mutating func register(_ type: LayerType, decoder: any LayerDecoder) {
        decoders[type] = decoder
        if StackDecoder.decodesInline(type) {
            usesStandardFastPath = false
        }
    }

    /// Declares that captures with link type `link` begin decoding as `type`.
    public mutating func mapLink(_ link: LinkType, to type: LayerType) {
        linkMapping[link] = type
    }

    /// The decoder for `type`, if one is registered.
    public func decoder(for type: LayerType) -> (any LayerDecoder)? {
        decoders[type]
    }

    /// Every layer type with a registered decoder (unordered).
    var registeredLayerTypes: [LayerType] { Array(decoders.keys) }

    /// The first layer type to decode for `link`, if a mapping exists.
    public func initialLayerType(for link: LinkType) -> LayerType? {
        linkMapping[link]
    }

    /// An empty registry that decodes everything as opaque ``Payload``.
    public static let empty = DecoderRegistry()
}
