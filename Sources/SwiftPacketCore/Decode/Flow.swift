import Foundation

/// One end of a network conversation — a MAC address, an IP address, or a
/// transport port — as a hashable value suitable for keying flow tables.
///
/// Mirrors GoPacket's `Endpoint`: the raw bytes plus a kind tag, so endpoints
/// of different layers never collide and each renders in its natural form.
public struct Endpoint: Hashable, Sendable, CustomStringConvertible {
    /// The layer an endpoint belongs to.
    public enum Kind: UInt8, Sendable, Hashable, Comparable {
        case mac = 0
        case ipv4 = 1
        case ipv6 = 2
        case port = 3

        public static func < (lhs: Kind, rhs: Kind) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    /// Inline fixed-width storage so standard MAC/IPv4/IPv6/port endpoints
    /// never allocate on the heap. Arbitrary-length custom endpoints fall back
    /// to `.other`.
    fileprivate enum Storage: Hashable, Sendable {
        case mac(MACAddress)
        case ipv4(IPv4Address)
        case ipv6(IPv6Address)
        case port(UInt16)
        case other(Kind, [UInt8])
    }

    fileprivate let storage: Storage

    public static func == (lhs: Endpoint, rhs: Endpoint) -> Bool {
        switch (lhs.storage, rhs.storage) {
        case let (.ipv4(a), .ipv4(b)): return a == b
        case let (.port(a), .port(b)): return a == b
        case let (.ipv6(a), .ipv6(b)): return a == b
        default: return lhs.storage == rhs.storage
        }
    }

    public var kind: Kind {
        switch storage {
        case .mac: return .mac
        case .ipv4: return .ipv4
        case .ipv6: return .ipv6
        case .port: return .port
        case let .other(k, _): return k
        }
    }

    /// The raw address/port bytes, big-endian (network order) for ports.
    public var bytes: [UInt8] {
        switch storage {
        case let .mac(m): return m.bytes
        case let .ipv4(v4): return v4.octets
        case let .ipv6(v6): return v6.bytes
        case let .port(p): return [UInt8(p >> 8), UInt8(p & 0xFF)]
        case let .other(_, b): return b
        }
    }

    public init(kind: Kind, bytes: [UInt8]) {
        switch kind {
        case .mac where bytes.count == 6:
            self.storage = .mac(MACAddress(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]))
        case .ipv4 where bytes.count == 4:
            self.storage = .ipv4(IPv4Address(bytes[0], bytes[1], bytes[2], bytes[3]))
        case .ipv6 where bytes.count == 16:
            self.storage = .ipv6(IPv6Address(bytes)!)
        case .port where bytes.count == 2:
            self.storage = .port(UInt16(bytes[0]) << 8 | UInt16(bytes[1]))
        default:
            self.storage = .other(kind, bytes)
        }
    }

    public init(_ mac: MACAddress) {
        self.storage = .mac(mac)
    }

    public init(_ address: IPv4Address) {
        self.storage = .ipv4(address)
    }

    public init(_ address: IPv6Address) {
        self.storage = .ipv6(address)
    }

    /// A transport-port endpoint.
    public init(port: UInt16) {
        self.storage = .port(port)
    }

    /// The port value, for a `.port` endpoint.
    public var port: UInt16? {
        if case let .port(p) = storage { return p }
        return nil
    }

    /// An IP address as two words, with an IPv4 address as the low half of the
    /// second; `nil` for anything else.
    package var ipWords: (high: UInt64, low: UInt64, isIPv6: Bool)? {
        switch storage {
        case let .ipv4(address): return (0, UInt64(address.rawValue), false)
        case let .ipv6(address): return (address.high, address.low, true)
        default: return nil
        }
    }

    /// How many bytes ``bytes`` has.
    var byteCount: Int {
        switch storage {
        case .mac: return 6
        case .ipv4: return 4
        case .ipv6: return 16
        case .port: return 2
        case let .other(_, bytes): return bytes.count
        }
    }

    /// Writes ``bytes``.
    func write(to writer: inout BufferWriter) {
        switch storage {
        case let .ipv4(address):
            writer.append(bigEndian: address.rawValue)
        case let .ipv6(address):
            writer.append(bigEndian: address.high)
            writer.append(bigEndian: address.low)
        case let .port(port):
            writer.append(bigEndian: port)
        case .mac, .other:
            for byte in bytes { writer.append(byte) }
        }
    }

    /// Byte-lexicographic ordering (kind, then length, then bytes), used to
    /// canonicalize flows into a direction-insensitive form without allocating
    /// for standard inline endpoints.
    static func precedes(_ lhs: Endpoint, _ rhs: Endpoint) -> Bool {
        if lhs.kind != rhs.kind { return lhs.kind < rhs.kind }
        switch (lhs.storage, rhs.storage) {
        case let (.mac(a), .mac(b)): return a < b
        case let (.ipv4(a), .ipv4(b)): return a < b
        case let (.ipv6(a), .ipv6(b)): return a < b
        case let (.port(a), .port(b)): return a < b
        default:
            let lb = lhs.bytes
            let rb = rhs.bytes
            if lb.count != rb.count { return lb.count < rb.count }
            for (left, right) in zip(lb, rb) where left != right { return left < right }
            return false
        }
    }

    public var description: String {
        switch storage {
        case let .mac(m): return m.description
        case let .ipv4(v4): return v4.description
        case let .ipv6(v6): return v6.description
        case let .port(p): return String(p)
        case let .other(k, b):
            switch k {
            case .mac:
                return b.map { String(format: "%02x", $0) }.joined(separator: ":")
            case .ipv4, .ipv6, .port:
                return "?"
            }
        }
    }
}

/// A directional pair of endpoints — the source and destination of one layer
/// of a packet (MAC↔MAC, IP↔IP, or port↔port).
///
/// `Flow` is directional: `a → b` and `b → a` are distinct and hash
/// differently, which is what you want for per-direction accounting. To key
/// both halves of a bidirectional conversation to one bucket, use
/// ``canonical`` (or ``ConnectionKey`` across layers), which orders the
/// endpoints so a flow and its reverse compare equal.
public struct Flow: Hashable, Sendable, CustomStringConvertible {
    public let source: Endpoint
    public let destination: Endpoint

    public init(source: Endpoint, destination: Endpoint) {
        self.source = source
        self.destination = destination
    }

    /// Address and port pairs are hashed as whole words, which costs far less
    /// than hashing each field and enum tag: flow tables hash one of these for
    /// every packet.
    public func hash(into hasher: inout Hasher) {
        switch (source.storage, destination.storage) {
        case let (.ipv4(from), .ipv4(to)):
            hasher.combine(UInt64(from.rawValue) << 32 | UInt64(to.rawValue))
        case let (.ipv6(from), .ipv6(to)):
            hasher.combine(from.high)
            hasher.combine(from.low)
            hasher.combine(to.high)
            hasher.combine(to.low)
        default:
            if let ports {
                hasher.combine(UInt64(ports))
            } else {
                hasher.combine(source.storage)
                hasher.combine(destination.storage)
            }
        }
    }

    /// Both ports of a transport flow, source first.
    fileprivate var ports: UInt32? {
        guard case let .port(from) = source.storage, case let .port(to) = destination.storage else { return nil }
        return UInt32(from) << 16 | UInt32(to)
    }

    /// The same conversation with source and destination swapped.
    public var reversed: Flow {
        Flow(source: destination, destination: source)
    }

    /// A direction-insensitive form: the endpoints sorted into a stable order,
    /// so `a → b` and `b → a` produce equal canonical flows (and equal
    /// hashes). Use this as a dictionary key to fold both directions together.
    public var canonical: Flow {
        Endpoint.precedes(destination, source) ? reversed : self
    }

    public var description: String {
        "\(source) → \(destination)"
    }
}

/// A bidirectional connection key spanning the network and transport layers —
/// the canonical 5-tuple (addresses, ports, and IP protocol). Equal for both
/// directions of the same connection, while distinguishing protocols (such as
/// TCP vs UDP on the same ports).
///
/// Build one with ``Packet/connectionKey``; use it to correlate the two halves
/// of a TCP/UDP/SCTP conversation in a flow table.
public struct ConnectionKey: Hashable, Sendable, CustomStringConvertible {
    /// Flow tables copy, hash and compare a key for every packet, so the
    /// common ones, IP addresses with or without ports, are plain words: the
    /// high and low half of either address (see ``Endpoint/ipWords``).
    private let sourceHigh: UInt64
    private let sourceLow: UInt64
    private let destinationHigh: UInt64
    private let destinationLow: UInt64
    /// Both ports, then the protocol, then the flags below.
    private let tail: UInt64
    /// The flows of any other key.
    private let general: GeneralFlows?

    private static let hasProto: UInt64 = 1 << 40
    private static let hasPorts: UInt64 = 1 << 41
    private static let isIPv6: UInt64 = 1 << 42

    private final class GeneralFlows: Hashable, Sendable {
        let network: Flow
        let transport: Flow?

        init(network: Flow, transport: Flow?) {
            self.network = network
            self.transport = transport
        }

        static func == (lhs: GeneralFlows, rhs: GeneralFlows) -> Bool {
            lhs.network == rhs.network && lhs.transport == rhs.transport
        }

        func hash(into hasher: inout Hasher) {
            hasher.combine(network)
            hasher.combine(transport)
        }
    }

    /// Direct IPv4 initializer for ``DecodedStack/connectionKey``, avoiding
    /// intermediate ``Endpoint`` and ``Flow`` enum construction.
    @inline(__always)
    init(
        ipv4Source: UInt32, ipv4Destination: UInt32,
        sourcePort: UInt16?, destinationPort: UInt16?,
        proto: IPProtocol?
    ) {
        let protoBits = proto.map { Self.hasProto | UInt64($0.rawValue) << 32 } ?? 0
        var isReversed = ipv4Destination < ipv4Source
        var portBits: UInt64 = 0
        if let sp = sourcePort, let dp = destinationPort {
            if ipv4Source == ipv4Destination { isReversed = dp < sp }
            portBits = Self.hasPorts | UInt64(isReversed ? UInt32(dp) << 16 | UInt32(sp) : UInt32(sp) << 16 | UInt32(dp))
        }
        sourceHigh = 0
        destinationHigh = 0
        if isReversed {
            sourceLow = UInt64(ipv4Destination)
            destinationLow = UInt64(ipv4Source)
        } else {
            sourceLow = UInt64(ipv4Source)
            destinationLow = UInt64(ipv4Destination)
        }
        tail = protoBits | portBits
        general = nil
    }

    /// Direct IPv6 initializer for ``DecodedStack/connectionKey``, avoiding
    /// intermediate ``Endpoint`` and ``Flow`` enum construction.
    @inline(__always)
    init(
        ipv6Source: IPv6Address, ipv6Destination: IPv6Address,
        sourcePort: UInt16?, destinationPort: UInt16?,
        proto: IPProtocol?
    ) {
        let protoBits = proto.map { Self.hasProto | UInt64($0.rawValue) << 32 } ?? 0
        var isReversed = (ipv6Destination.high, ipv6Destination.low) < (ipv6Source.high, ipv6Source.low)
        var portBits: UInt64 = 0
        if let sp = sourcePort, let dp = destinationPort {
            if ipv6Source.high == ipv6Destination.high && ipv6Source.low == ipv6Destination.low {
                isReversed = dp < sp
            }
            portBits = Self.hasPorts | UInt64(isReversed ? UInt32(dp) << 16 | UInt32(sp) : UInt32(sp) << 16 | UInt32(dp))
        }
        if isReversed {
            sourceHigh = ipv6Destination.high
            sourceLow = ipv6Destination.low
            destinationHigh = ipv6Source.high
            destinationLow = ipv6Source.low
        } else {
            sourceHigh = ipv6Source.high
            sourceLow = ipv6Source.low
            destinationHigh = ipv6Destination.high
            destinationLow = ipv6Destination.low
        }
        tail = protoBits | portBits | Self.isIPv6
        general = nil
    }

    public init(network: Flow, transport: Flow?, proto: IPProtocol? = nil) {
        // Canonicalize the network and transport flows *together* so both
        // directions map equal AND each address stays paired with its own
        // port. (Canonicalizing them independently could pair a source address
        // with the peer's port when the two flows sort in opposite orders.)
        let protoBits = proto.map { Self.hasProto | UInt64($0.rawValue) << 32 } ?? 0
        let ports = transport.map(\.ports)
        if let source = network.source.ipWords, let destination = network.destination.ipWords,
            source.isIPv6 == destination.isIPv6, ports != .some(nil)
        {
            var portBits: UInt64 = 0
            var isReversed = (destination.high, destination.low) < (source.high, source.low)
            if case let .some(.some(ports)) = ports {
                let (from, to) = (ports >> 16, ports & 0xFFFF)
                if source.high == destination.high, source.low == destination.low { isReversed = to < from }
                portBits = Self.hasPorts | UInt64(isReversed ? to << 16 | from : ports)
            }
            let (first, second) = isReversed ? (destination, source) : (source, destination)
            sourceHigh = first.high
            sourceLow = first.low
            destinationHigh = second.high
            destinationLow = second.low
            tail = protoBits | portBits | (source.isIPv6 ? Self.isIPv6 : 0)
            general = nil
            return
        }

        let isReversed: Bool
        if Endpoint.precedes(network.destination, network.source) {
            isReversed = true
        } else if network.source == network.destination, let transport {
            isReversed = Endpoint.precedes(transport.destination, transport.source)
        } else {
            isReversed = false
        }
        sourceHigh = 0
        sourceLow = 0
        destinationHigh = 0
        destinationLow = 0
        tail = protoBits
        general = GeneralFlows(
            network: isReversed ? network.reversed : network,
            transport: isReversed ? transport?.reversed : transport)
    }

    public var network: Flow {
        if let general { return general.network }
        func endpoint(_ high: UInt64, _ low: UInt64) -> Endpoint {
            tail & Self.isIPv6 != 0
                ? Endpoint(IPv6Address(high: high, low: low))
                : Endpoint(IPv4Address(rawValue: UInt32(truncatingIfNeeded: low)))
        }
        return Flow(
            source: endpoint(sourceHigh, sourceLow), destination: endpoint(destinationHigh, destinationLow))
    }

    public var transport: Flow? {
        if let general { return general.transport }
        guard tail & Self.hasPorts != 0 else { return nil }
        return Flow(
            source: Endpoint(port: UInt16(truncatingIfNeeded: tail >> 16)),
            destination: Endpoint(port: UInt16(truncatingIfNeeded: tail)))
    }

    /// The L4 IP protocol (TCP, UDP, SCTP, ICMP, …), preventing collisions
    /// between different protocols sharing the same endpoints (e.g. TCP/443 vs
    /// UDP/443 QUIC).
    public var proto: IPProtocol? {
        tail & Self.hasProto != 0 ? IPProtocol(rawValue: UInt8(truncatingIfNeeded: tail >> 32)) : nil
    }

    public static func == (lhs: ConnectionKey, rhs: ConnectionKey) -> Bool {
        lhs.sourceLow == rhs.sourceLow && lhs.destinationLow == rhs.destinationLow && lhs.tail == rhs.tail
            && lhs.sourceHigh == rhs.sourceHigh && lhs.destinationHigh == rhs.destinationHigh
            && (lhs.general === rhs.general || lhs.general == rhs.general)
    }

    public func hash(into hasher: inout Hasher) {
        if let general {
            hasher.combine(general)
        } else if tail & Self.isIPv6 != 0 {
            hasher.combine(sourceHigh)
            hasher.combine(sourceLow)
            hasher.combine(destinationHigh)
            hasher.combine(destinationLow)
        } else {
            hasher.combine(sourceLow << 32 | destinationLow)
        }
        hasher.combine(tail)
    }

    public var description: String {
        let protoPrefix = proto.map { "\($0) " } ?? ""
        if let transport {
            return "\(protoPrefix)\(network) / \(transport)"
        }
        return "\(protoPrefix)\(network)"
    }
}

extension Packet {
    /// The link-layer flow (source → destination MAC), if the packet has an
    /// Ethernet layer.
    public var linkFlow: Flow? {
        guard let ethernet = layer(Ethernet.self) else { return nil }
        return Flow(source: Endpoint(ethernet.source), destination: Endpoint(ethernet.destination))
    }

    /// The network-layer flow (source → destination IP) of the outermost IPv4
    /// or IPv6 layer.
    public var networkFlow: Flow? {
        for layer in layers {
            if let flow = Self.networkFlow(of: layer) { return flow }
        }
        return nil
    }

    private static func networkFlow(of layer: any Layer) -> Flow? {
        if let ip = cast(layer, to: IPv4.self) {
            return Flow(source: Endpoint(ip.sourceAddress), destination: Endpoint(ip.destinationAddress))
        }
        if let ip = cast(layer, to: IPv6.self) {
            return Flow(source: Endpoint(ip.sourceAddress), destination: Endpoint(ip.destinationAddress))
        }
        return nil
    }

    /// The transport of ``transportFlow`` (or an ICMP message) together with
    /// the addresses and protocol of the IP header that directly encloses it.
    ///
    /// In a tunnel, ``networkFlow`` and ``transportFlow`` can describe
    /// different packets, the outer and the inner one. Use this wherever
    /// addresses and ports identify one connection. Without a transport it
    /// describes the outermost IP header; `nil` without an IP layer.
    package var pairedFlow: (network: Flow, transport: Flow?, proto: IPProtocol?)? {
        guard let outermost = outermostIPIndex else { return nil }
        let transport = firstTransport(from: outermost)
        var enclosing = outermost
        if let inner = transport?.index ?? layers.firstIndex(where: { type(of: $0) == ICMPv4.self || type(of: $0) == ICMPv6.self }) {
            enclosing = layers[..<inner].lastIndex { isIP($0) } ?? outermost
        }
        guard let network = Self.networkFlow(of: layers[enclosing]) else { return nil }
        return (network, transport?.flow, ipProtocol(ofIPLayerAt: enclosing))
    }

    /// The transport-layer flow (source → destination port), for TCP, UDP,
    /// SCTP, or UDP-Lite.
    public var transportFlow: Flow? {
        firstTransport(from: 0)?.flow
    }

    /// The first layer at or after `start` that has ports, looking for TCP,
    /// then UDP, SCTP and UDP-Lite.
    private func firstTransport(from start: Int) -> (index: Int, flow: Flow)? {
        if let tcp = first(TCP.self, from: start) {
            return (tcp.index, Flow(source: Endpoint(port: tcp.layer.sourcePort), destination: Endpoint(port: tcp.layer.destinationPort)))
        }
        if let udp = first(UDP.self, from: start) {
            return (udp.index, Flow(source: Endpoint(port: udp.layer.sourcePort), destination: Endpoint(port: udp.layer.destinationPort)))
        }
        if let sctp = first(SCTP.self, from: start) {
            return (sctp.index, Flow(source: Endpoint(port: sctp.layer.sourcePort), destination: Endpoint(port: sctp.layer.destinationPort)))
        }
        if let udpLite = first(UDPLite.self, from: start) {
            return (udpLite.index, Flow(source: Endpoint(port: udpLite.layer.sourcePort), destination: Endpoint(port: udpLite.layer.destinationPort)))
        }
        return nil
    }

    private func first<L: Layer>(_ type: L.Type, from start: Int) -> (index: Int, layer: L)? {
        for index in start..<layers.count {
            if let layer = cast(layers[index], to: L.self) { return (index, layer) }
        }
        return nil
    }

    /// A bidirectional connection key (canonical 5-tuple: network flow,
    /// transport flow, and IP protocol), or `nil` if the packet has no network
    /// layer. Both directions of a conversation produce equal keys. In a
    /// tunnel, the addresses and protocol are those of the IP header around the
    /// transport.
    public var connectionKey: ConnectionKey? {
        guard let flow = pairedFlow else { return nil }
        return ConnectionKey(network: flow.network, transport: flow.transport, proto: flow.proto)
    }
}

extension ConnectionKey {
    package var monitorHash: UInt64 {
        MonitorRoute.mix(MonitorRoute.address(sourceHigh, sourceLow),
                         MonitorRoute.address(destinationHigh, destinationLow))
    }
}
