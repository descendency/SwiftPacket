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
    public let network: Flow
    public let transport: Flow?
    /// The L4 IP protocol (TCP, UDP, SCTP, ICMP, …), preventing collisions
    /// between different protocols sharing the same endpoints (e.g. TCP/443 vs
    /// UDP/443 QUIC).
    public let proto: IPProtocol?

    public init(network: Flow, transport: Flow?, proto: IPProtocol? = nil) {
        // Canonicalize the network and transport flows *together* so both
        // directions map equal AND each address stays paired with its own
        // port. (Canonicalizing them independently could pair a source address
        // with the peer's port when the two flows sort in opposite orders.)
        let flip: Bool
        if Endpoint.precedes(network.destination, network.source) {
            flip = true
        } else if network.source == network.destination,
            let transport, Endpoint.precedes(transport.destination, transport.source)
        {
            flip = true
        } else {
            flip = false
        }
        self.network = flip ? network.reversed : network
        self.transport = flip ? transport?.reversed : transport
        self.proto = proto
    }

    /// Hashes the ports and protocol as one word (see ``Flow/hash(into:)``).
    public func hash(into hasher: inout Hasher) {
        hasher.combine(network)
        let tail = UInt64(proto.map { 0x100 | UInt16($0.rawValue) } ?? 0) << 32
        if let transport {
            if let ports = transport.ports {
                hasher.combine(tail | UInt64(ports))
                return
            }
            hasher.combine(transport)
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

    /// The network-layer flow (source → destination IP), for IPv4 or IPv6.
    public var networkFlow: Flow? {
        if let ip = layer(IPv4.self) {
            return Flow(source: Endpoint(ip.sourceAddress), destination: Endpoint(ip.destinationAddress))
        }
        if let ip = layer(IPv6.self) {
            return Flow(source: Endpoint(ip.sourceAddress), destination: Endpoint(ip.destinationAddress))
        }
        return nil
    }

    /// The transport-layer flow (source → destination port), for TCP, UDP,
    /// SCTP, or UDP-Lite.
    public var transportFlow: Flow? {
        if let tcp = layer(TCP.self) {
            return Flow(source: Endpoint(port: tcp.sourcePort), destination: Endpoint(port: tcp.destinationPort))
        }
        if let udp = layer(UDP.self) {
            return Flow(source: Endpoint(port: udp.sourcePort), destination: Endpoint(port: udp.destinationPort))
        }
        if let sctp = layer(SCTP.self) {
            return Flow(source: Endpoint(port: sctp.sourcePort), destination: Endpoint(port: sctp.destinationPort))
        }
        if let udpLite = layer(UDPLite.self) {
            return Flow(source: Endpoint(port: udpLite.sourcePort), destination: Endpoint(port: udpLite.destinationPort))
        }
        return nil
    }

    /// A bidirectional connection key (canonical 5-tuple: network flow,
    /// transport flow, and IP protocol), or `nil` if the packet has no network
    /// layer. Both directions of a conversation produce equal keys.
    public var connectionKey: ConnectionKey? {
        guard let networkFlow else { return nil }
        return ConnectionKey(network: networkFlow, transport: transportFlow, proto: ipProtocol)
    }
}
