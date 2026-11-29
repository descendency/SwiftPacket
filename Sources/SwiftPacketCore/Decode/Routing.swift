import Foundation

// MARK: - Public routing types

/// A rule that sends a UDP or TCP payload to a layer type by port number.
///
/// Port routes live in ordered lists on ``DecoderRegistry``
/// (``DecoderRegistry/udpPortRoutes`` and ``DecoderRegistry/tcpPortRoutes``).
/// When a transport header is decoded, the routes are tried in order and the
/// first one whose ``port`` matches (according to ``match``) wins.
///
/// A route to ``LayerType/payload`` still *claims* the port, so later routes
/// are not tried, but it lets the ``PayloadSniffer/Phase/afterPortRoutes``
/// sniffers inspect the bytes. The standard registry uses this for UDP 443,
/// where QUIC and DTLS are told apart by content.
public struct PortRoute: Sendable, Hashable, CustomStringConvertible {
    /// Which of the two transport ports a ``PortRoute`` compares against.
    public enum Match: Sendable, Hashable {
        /// Either the source or the destination port.
        case either
        /// Only the source port.
        case source
        /// Only the destination port (for example VXLAN's UDP 4789, which is
        /// fixed only on the receiving side).
        case destination
    }

    public var port: UInt16
    public var match: Match
    public var layerType: LayerType

    public init(port: UInt16, match: Match = .either, layerType: LayerType) {
        self.port = port
        self.match = match
        self.layerType = layerType
    }

    /// Whether this route applies to a segment with the given ports.
    @inline(__always)
    public func matches(sourcePort: UInt16, destinationPort: UInt16) -> Bool {
        switch match {
        case .either: return sourcePort == port || destinationPort == port
        case .source: return sourcePort == port
        case .destination: return destinationPort == port
        }
    }

    public var description: String {
        switch match {
        case .either: return "port \(port) → \(layerType)"
        case .source: return "source port \(port) → \(layerType)"
        case .destination: return "destination port \(port) → \(layerType)"
        }
    }
}

/// A content-based rule that can claim a UDP or TCP payload for a layer type.
///
/// Sniffers live in ordered lists on ``DecoderRegistry``
/// (``DecoderRegistry/udpSniffers`` and ``DecoderRegistry/tcpSniffers``) and
/// see the transport payload plus both ports. The first sniffer whose
/// predicate returns `true` decides the next layer.
///
/// ```swift
/// // Anything that starts with the magic "MYP1" is MyProto, on any port.
/// registry.addUDPSniffer(PayloadSniffer(name: "myproto", layerType: .myProto) { payload, _, _ in
///     payload.starts(with: [0x4D, 0x59, 0x50, 0x31])
/// })
/// ```
///
/// Predicates run once per routed packet on the decode hot path: keep them
/// cheap, index from `payload.startIndex`, and never trap on short input.
public struct PayloadSniffer: Sendable {
    /// When a sniffer runs relative to the port routes.
    public enum Phase: Sendable, Hashable {
        /// Runs before any port route; a match overrides the port routes.
        case beforePortRoutes
        /// Runs only when no port route matched, or when the matching route
        /// targets ``LayerType/payload``. This is the phase the standard
        /// QUIC, DTLS, and TLS sniffers use.
        case afterPortRoutes
    }

    /// Identifies the sniffer for ``DecoderRegistry/removeUDPSniffer(named:)``
    /// and replacement. The standard sniffers are named `"quic"` and `"dtls"`
    /// (UDP) and `"tls"` (TCP).
    public let name: String
    /// The layer type the payload decodes as when the predicate matches.
    public let layerType: LayerType
    public let phase: Phase
    private let predicate: @Sendable (Data, UInt16, UInt16) -> Bool
    /// Non-zero for the sniffers the standard registry ships, so a registry
    /// whose sniffer list is exactly the standard one keeps the static fast
    /// path even after being edited and restored.
    let builtInID: UInt8

    /// Creates a sniffer.
    ///
    /// - Parameters:
    ///   - name: An identifier, unique within one sniffer list.
    ///   - layerType: The layer to decode the payload as when `matches` holds.
    ///   - phase: Whether to run before or after the port routes.
    ///   - matches: The predicate, called with `(payload, sourcePort,
    ///     destinationPort)`. `payload` is never empty.
    public init(
        name: String,
        layerType: LayerType,
        phase: Phase = .afterPortRoutes,
        matches: @escaping @Sendable (_ payload: Data, _ sourcePort: UInt16, _ destinationPort: UInt16) -> Bool
    ) {
        self.init(name: name, layerType: layerType, phase: phase, builtInID: 0, matches: matches)
    }

    init(
        name: String, layerType: LayerType, phase: Phase, builtInID: UInt8,
        matches: @escaping @Sendable (Data, UInt16, UInt16) -> Bool
    ) {
        self.name = name
        self.layerType = layerType
        self.phase = phase
        self.builtInID = builtInID
        self.predicate = matches
    }

    /// Runs the predicate.
    @inline(__always)
    public func matches(_ payload: Data, sourcePort: UInt16, destinationPort: UInt16) -> Bool {
        predicate(payload, sourcePort, destinationPort)
    }
}

// MARK: - Routing requests

extension NextDecode {
    /// Asks the driver to decode `data` as whatever the registry routes
    /// `etherType` to (``DecoderRegistry/layerType(forEtherType:)``).
    @inline(__always)
    public static func etherType(_ etherType: EtherType, _ data: Data) -> NextDecode {
        .next(LayerType(routing: .etherType, key: UInt32(etherType.rawValue), name: "EtherTypeRoute"), data)
    }

    /// Asks the driver to decode `data` as whatever the registry routes IP
    /// protocol number `proto` to (``DecoderRegistry/layerType(forIPProtocol:)``).
    @inline(__always)
    public static func ipProtocol(_ proto: IPProtocol, _ data: Data) -> NextDecode {
        .next(LayerType(routing: .ipProtocol, key: UInt32(proto.rawValue), name: "IPProtocolRoute"), data)
    }

    /// Asks the driver to decode the UDP payload `data` as whatever the
    /// registry's UDP port routes and sniffers choose
    /// (``DecoderRegistry/layerType(forUDPSource:destination:payload:)``).
    @inline(__always)
    public static func udpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode {
        let key = UInt32(source) << 16 | UInt32(destination)
        return .next(LayerType(routing: .udpPorts, key: key, name: "UDPPortRoute"), data)
    }

    /// Asks the driver to decode the TCP payload `data` as whatever the
    /// registry's TCP port routes and sniffers choose
    /// (``DecoderRegistry/layerType(forTCPSource:destination:payload:)``).
    @inline(__always)
    public static func tcpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode {
        let key = UInt32(source) << 16 | UInt32(destination)
        return .next(LayerType(routing: .tcpPorts, key: key, name: "TCPPortRoute"), data)
    }

    /// Resolves a routing request against `registry`'s routing tables,
    /// yielding ``next(_:_:)`` with a concrete layer type. ``done`` and
    /// already-concrete values are returned unchanged.
    ///
    /// The decode drivers do this automatically; call it when invoking a
    /// ``LayerDecoder`` directly and you want to know which layer type the
    /// remaining bytes would decode as.
    public func resolved(using registry: DecoderRegistry = .standard) -> NextDecode {
        guard let (type, data) = registry.route(self) else { return .done }
        return .next(type, data)
    }
}

/// How the built-in hot decoders (`decodeValue`) phrase a routed hand-off.
///
/// The public ``LayerDecoder/decode(_:)`` entry points use ``DeferredRouting``
/// and return routing requests for the driver to resolve. ``StackDecoder``'s
/// inline fast path passes its registry instead, so the next layer type is
/// resolved in place (for unmodified tables, by the same static switch the
/// decoders used before routing was configurable) and no placeholder is
/// built or decoded.
protocol NextLayerRouter {
    func etherType(_ etherType: EtherType, _ data: Data) -> NextDecode
    func ipProtocol(_ proto: IPProtocol, _ data: Data) -> NextDecode
    func udpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode
    func tcpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode
}

/// Emits routing requests (``LayerType/isRoutingRequest`` placeholders).
struct DeferredRouting: NextLayerRouter {
    @inline(__always)
    func etherType(_ etherType: EtherType, _ data: Data) -> NextDecode { .etherType(etherType, data) }
    @inline(__always)
    func ipProtocol(_ proto: IPProtocol, _ data: Data) -> NextDecode { .ipProtocol(proto, data) }
    @inline(__always)
    func udpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode {
        .udpPorts(source: source, destination: destination, data)
    }
    @inline(__always)
    func tcpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode {
        .tcpPorts(source: source, destination: destination, data)
    }
}

/// Resolves immediately through the registry's tables.
extension DecoderRegistry: NextLayerRouter {
    @inline(__always)
    func etherType(_ etherType: EtherType, _ data: Data) -> NextDecode {
        .next(layerType(forEtherType: etherType), data)
    }
    @inline(__always)
    func ipProtocol(_ proto: IPProtocol, _ data: Data) -> NextDecode {
        .next(layerType(forIPProtocol: proto), data)
    }
    @inline(__always)
    func udpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode {
        .next(layerType(forUDPSource: source, destination: destination, payload: data), data)
    }
    @inline(__always)
    func tcpPorts(source: UInt16, destination: UInt16, _ data: Data) -> NextDecode {
        .next(layerType(forTCPSource: source, destination: destination, payload: data), data)
    }
}

/// The kinds of routing request a placeholder ``LayerType`` can carry.
enum RoutingKind: UInt8 {
    case etherType = 1
    case ipProtocol = 2
    case udpPorts = 3
    case tcpPorts = 4
}

extension LayerType {
    /// A routing-request placeholder: negative id, kind in bits 32–39, key in
    /// the low 32 bits.
    @inline(__always)
    init(routing kind: RoutingKind, key: UInt32, name: String) {
        let bits = UInt(1) << 63 | UInt(kind.rawValue) << 32 | UInt(key)
        self.init(unchecked: Int(bitPattern: bits), name: name, category: .payload)
    }

    /// Whether this is a placeholder for a routing request (see
    /// ``NextDecode/etherType(_:_:)`` and friends) rather than a real layer
    /// type. Routing requests have negative ids; the decode drivers resolve
    /// them through the registry and never record them as a layer.
    @inline(__always)
    public var isRoutingRequest: Bool { id < 0 }
}

// MARK: - Registry storage

/// One transport's routing: ordered port routes and ordered sniffers.
struct TransportRoutes: Sendable {
    var ports: [PortRoute]
    var sniffers: [PayloadSniffer]

    /// Table-driven resolution (the customized path). The standard tables
    /// are resolved by static switches in the decoders' files instead.
    func layerType(source: UInt16, destination: UInt16, payload: Data) -> LayerType {
        for sniffer in sniffers where sniffer.phase == .beforePortRoutes {
            if sniffer.matches(payload, sourcePort: source, destinationPort: destination) {
                return sniffer.layerType
            }
        }
        var routed = LayerType.payload
        for route in ports where route.matches(sourcePort: source, destinationPort: destination) {
            routed = route.layerType
            break
        }
        if routed != .payload { return routed }
        for sniffer in sniffers where sniffer.phase == .afterPortRoutes {
            if sniffer.matches(payload, sourcePort: source, destinationPort: destination) {
                return sniffer.layerType
            }
        }
        return .payload
    }

    func isEquivalent(to other: TransportRoutes) -> Bool {
        guard ports == other.ports, sniffers.count == other.sniffers.count else { return false }
        for (lhs, rhs) in zip(sniffers, other.sniffers) {
            if lhs.builtInID == 0 || lhs.builtInID != rhs.builtInID { return false }
        }
        return true
    }
}

/// The routing tables behind a ``DecoderRegistry``, held in one immutable
/// reference so copying a registry (which every `Packet.decode` does) costs a
/// single retain however many tables there are. Mutations build a new
/// instance; they happen at configuration time, not per packet.
final class RouteStorage: Sendable {
    /// EtherTypes whose layer differs from the standard mapping.
    let etherTypeOverrides: [EtherType: LayerType]
    /// IP protocols whose layer differs from the standard mapping.
    let ipProtocolOverrides: [IPProtocol: LayerType]
    let udp: TransportRoutes
    let tcp: TransportRoutes

    init(
        etherTypeOverrides: [EtherType: LayerType], ipProtocolOverrides: [IPProtocol: LayerType],
        udp: TransportRoutes, tcp: TransportRoutes
    ) {
        self.etherTypeOverrides = etherTypeOverrides
        self.ipProtocolOverrides = ipProtocolOverrides
        self.udp = udp
        self.tcp = tcp
    }

    static let standard = RouteStorage(
        etherTypeOverrides: [:], ipProtocolOverrides: [:],
        udp: TransportRoutes(ports: standardUDPPortRoutes, sniffers: standardUDPSniffers),
        tcp: TransportRoutes(ports: [], sniffers: standardTCPSniffers))
}

/// Which routing tables differ from the standard ones. A clear bit means the
/// driver may use the static switch for that table.
struct CustomizedRoutes: OptionSet, Sendable {
    let rawValue: UInt8
    static let etherType = CustomizedRoutes(rawValue: 1 << 0)
    static let ipProtocol = CustomizedRoutes(rawValue: 1 << 1)
    static let udp = CustomizedRoutes(rawValue: 1 << 2)
    static let tcp = CustomizedRoutes(rawValue: 1 << 3)
}

// MARK: - DecoderRegistry routing API

extension DecoderRegistry {
    /// Resolves `next` to a concrete layer type and the bytes to decode with
    /// it, or `nil` when decoding stops. Shared by ``LayerIterator`` and
    /// ``StackDecoder``.
    @inline(__always)
    func route(_ next: NextDecode) -> (LayerType, Data)? {
        guard case let .next(type, data) = next else { return nil }
        if !type.isRoutingRequest { return (type, data) }
        return (layerType(forRoutingRequestID: type.id, payload: data), data)
    }

    /// Resolves the id of a routing-request placeholder
    /// (``LayerType/isRoutingRequest``) to the layer type the tables choose.
    @inline(__always)
    func layerType(forRoutingRequestID id: Int, payload: Data) -> LayerType {
        let bits = UInt(bitPattern: id)
        let key = UInt32(truncatingIfNeeded: bits)
        switch RoutingKind(rawValue: UInt8(truncatingIfNeeded: bits >> 32)) {
        case .etherType:
            return layerType(forEtherType: EtherType(rawValue: UInt16(truncatingIfNeeded: key)))
        case .ipProtocol:
            return layerType(forIPProtocol: IPProtocol(rawValue: UInt8(truncatingIfNeeded: key)))
        case .udpPorts:
            return layerType(
                forUDPSource: UInt16(truncatingIfNeeded: key >> 16),
                destination: UInt16(truncatingIfNeeded: key), payload: payload)
        case .tcpPorts:
            return layerType(
                forTCPSource: UInt16(truncatingIfNeeded: key >> 16),
                destination: UInt16(truncatingIfNeeded: key), payload: payload)
        case nil:
            return .payload
        }
    }

    // MARK: EtherType

    /// The layer type a payload with `etherType` decodes as (Ethernet, 802.1Q,
    /// Linux SLL, LLC/SNAP, GRE, Geneve, and any decoder returning
    /// ``NextDecode/etherType(_:_:)``). Unrouted EtherTypes give
    /// ``LayerType/payload``.
    @inline(__always)
    public func layerType(forEtherType etherType: EtherType) -> LayerType {
        if customizedRoutes.contains(.etherType),
            let type = routeStorage.etherTypeOverrides[etherType]
        {
            return type
        }
        return etherNextLayerType(for: etherType)
    }

    /// Routes payloads with `etherType` to `type`, replacing any existing
    /// route for it.
    ///
    /// ```swift
    /// registry.route(etherType: EtherType(rawValue: 0x88B5), to: .myProto)
    /// ```
    public mutating func route(etherType: EtherType, to type: LayerType) {
        var overrides = routeStorage.etherTypeOverrides
        if type == etherNextLayerType(for: etherType) {
            overrides[etherType] = nil
        } else {
            overrides[etherType] = type
        }
        replaceRoutes(etherTypeOverrides: overrides)
    }

    /// Removes the route for `etherType`, so its payload decodes as
    /// ``LayerType/payload``.
    public mutating func removeRoute(etherType: EtherType) {
        route(etherType: etherType, to: .payload)
    }

    // MARK: IP protocol

    /// The layer type an IPv4 payload, IPv6 payload, or IPv6 extension-header
    /// / AH payload with protocol number `proto` decodes as (and any decoder
    /// returning ``NextDecode/ipProtocol(_:_:)``). Unrouted numbers give
    /// ``LayerType/payload``.
    @inline(__always)
    public func layerType(forIPProtocol proto: IPProtocol) -> LayerType {
        if customizedRoutes.contains(.ipProtocol),
            let type = routeStorage.ipProtocolOverrides[proto]
        {
            return type
        }
        return ipNextLayerType(for: proto)
    }

    /// Routes IP payloads with protocol number `proto` to `type`, replacing
    /// any existing route for it.
    public mutating func route(ipProtocol proto: IPProtocol, to type: LayerType) {
        var overrides = routeStorage.ipProtocolOverrides
        if type == ipNextLayerType(for: proto) {
            overrides[proto] = nil
        } else {
            overrides[proto] = type
        }
        replaceRoutes(ipProtocolOverrides: overrides)
    }

    /// Removes the route for `proto`, so its payload decodes as
    /// ``LayerType/payload``.
    public mutating func removeRoute(ipProtocol proto: IPProtocol) {
        route(ipProtocol: proto, to: .payload)
    }

    // MARK: UDP

    /// The ordered UDP port routes; the first matching route wins. See
    /// ``PortRoute`` for how routes and sniffers interact. Assigning replaces
    /// the whole list.
    public var udpPortRoutes: [PortRoute] {
        get { routeStorage.udp.ports }
        set { replaceRoutes(udp: TransportRoutes(ports: newValue, sniffers: routeStorage.udp.sniffers)) }
    }

    /// The ordered UDP payload sniffers. Assigning replaces the whole list.
    public var udpSniffers: [PayloadSniffer] {
        get { routeStorage.udp.sniffers }
        set { replaceRoutes(udp: TransportRoutes(ports: routeStorage.udp.ports, sniffers: newValue)) }
    }

    /// The layer type a UDP payload decodes as, given the datagram's ports.
    public func layerType(forUDPSource source: UInt16, destination: UInt16, payload: Data) -> LayerType {
        if customizedRoutes.contains(.udp) {
            return routeStorage.udp.layerType(source: source, destination: destination, payload: payload)
        }
        return UDPDecoder.nextLayerType(source: source, destination: destination, payload: payload)
    }

    /// Routes UDP `port` to `type`.
    ///
    /// If a route with the same `port` and `match` exists it is replaced in
    /// place, keeping its precedence; otherwise the new route is inserted
    /// ahead of all existing routes, so it takes precedence over the standard
    /// ones (a datagram from port 53 to your port is then yours, not DNS).
    /// For full control over order, edit ``udpPortRoutes`` directly.
    ///
    /// ```swift
    /// registry.route(udpPort: 9999, to: .myProto)
    /// ```
    public mutating func route(udpPort port: UInt16, matching match: PortRoute.Match = .either, to type: LayerType) {
        udpPortRoutes = Self.upserting(PortRoute(port: port, match: match, layerType: type), into: udpPortRoutes)
    }

    /// Removes every UDP route for `port` (whatever its match). Datagrams on
    /// that port then fall through to later routes and the sniffers.
    public mutating func removeRoutes(udpPort port: UInt16) {
        udpPortRoutes.removeAll { $0.port == port }
    }

    /// Adds `sniffer` to the UDP sniffers. A sniffer with the same name is
    /// replaced in place; otherwise the new one runs before the existing ones.
    public mutating func addUDPSniffer(_ sniffer: PayloadSniffer) {
        udpSniffers = Self.upserting(sniffer, into: udpSniffers)
    }

    /// Removes the UDP sniffer called `name`, if present (for example
    /// `"dtls"` to stop recognizing DTLS on arbitrary ports).
    public mutating func removeUDPSniffer(named name: String) {
        udpSniffers.removeAll { $0.name == name }
    }

    // MARK: TCP

    /// The ordered TCP port routes; the first matching route wins. The
    /// standard registry has none.
    public var tcpPortRoutes: [PortRoute] {
        get { routeStorage.tcp.ports }
        set { replaceRoutes(tcp: TransportRoutes(ports: newValue, sniffers: routeStorage.tcp.sniffers)) }
    }

    /// The ordered TCP payload sniffers. The standard registry has one,
    /// `"tls"`, which recognizes a TLS record header on any port.
    public var tcpSniffers: [PayloadSniffer] {
        get { routeStorage.tcp.sniffers }
        set { replaceRoutes(tcp: TransportRoutes(ports: routeStorage.tcp.ports, sniffers: newValue)) }
    }

    /// The layer type a TCP payload decodes as, given the segment's ports.
    public func layerType(forTCPSource source: UInt16, destination: UInt16, payload: Data) -> LayerType {
        if customizedRoutes.contains(.tcp) {
            return routeStorage.tcp.layerType(source: source, destination: destination, payload: payload)
        }
        return TLSDecoder.looksLikeTLSRecord(payload) ? .tls : .payload
    }

    /// Routes TCP `port` to `type`, with the same replace-or-insert-first
    /// rule as ``route(udpPort:matching:to:)``.
    ///
    /// TCP payloads are per-segment: a route sees whatever bytes one segment
    /// carries, not a reassembled stream.
    public mutating func route(tcpPort port: UInt16, matching match: PortRoute.Match = .either, to type: LayerType) {
        tcpPortRoutes = Self.upserting(PortRoute(port: port, match: match, layerType: type), into: tcpPortRoutes)
    }

    /// Removes every TCP route for `port`.
    public mutating func removeRoutes(tcpPort port: UInt16) {
        tcpPortRoutes.removeAll { $0.port == port }
    }

    /// Adds `sniffer` to the TCP sniffers (replacing one of the same name in
    /// place, otherwise running before the existing ones).
    public mutating func addTCPSniffer(_ sniffer: PayloadSniffer) {
        tcpSniffers = Self.upserting(sniffer, into: tcpSniffers)
    }

    /// Removes the TCP sniffer called `name`, if present.
    public mutating func removeTCPSniffer(named name: String) {
        tcpSniffers.removeAll { $0.name == name }
    }

    // MARK: Helpers

    private static func upserting(_ route: PortRoute, into routes: [PortRoute]) -> [PortRoute] {
        var routes = routes
        if let index = routes.firstIndex(where: { $0.port == route.port && $0.match == route.match }) {
            routes[index] = route
        } else {
            routes.insert(route, at: 0)
        }
        return routes
    }

    private static func upserting(_ sniffer: PayloadSniffer, into sniffers: [PayloadSniffer]) -> [PayloadSniffer] {
        var sniffers = sniffers
        if let index = sniffers.firstIndex(where: { $0.name == sniffer.name }) {
            sniffers[index] = sniffer
        } else {
            sniffers.insert(sniffer, at: 0)
        }
        return sniffers
    }

    private mutating func replaceRoutes(
        etherTypeOverrides: [EtherType: LayerType]? = nil,
        ipProtocolOverrides: [IPProtocol: LayerType]? = nil,
        udp: TransportRoutes? = nil,
        tcp: TransportRoutes? = nil
    ) {
        let old = routeStorage
        let storage = RouteStorage(
            etherTypeOverrides: etherTypeOverrides ?? old.etherTypeOverrides,
            ipProtocolOverrides: ipProtocolOverrides ?? old.ipProtocolOverrides,
            udp: udp ?? old.udp,
            tcp: tcp ?? old.tcp)
        let standard = RouteStorage.standard
        var customized: CustomizedRoutes = []
        if !storage.etherTypeOverrides.isEmpty { customized.insert(.etherType) }
        if !storage.ipProtocolOverrides.isEmpty { customized.insert(.ipProtocol) }
        if !storage.udp.isEquivalent(to: standard.udp) { customized.insert(.udp) }
        if !storage.tcp.isEquivalent(to: standard.tcp) { customized.insert(.tcp) }
        routeStorage = customized.isEmpty ? standard : storage
        customizedRoutes = customized
    }

    /// Test hook: forces every table onto the table-driven (customized) path
    /// while keeping the standard contents, so tests can check that the
    /// tables reproduce the static switches exactly.
    func forcingTableRouting() -> DecoderRegistry {
        var copy = self
        copy.customizedRoutes = [.etherType, .ipProtocol, .udp, .tcp]
        return copy
    }
}
