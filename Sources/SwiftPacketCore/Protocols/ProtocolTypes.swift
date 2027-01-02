import Foundation

/// An EtherType value from an Ethernet frame's type field.
public struct EtherType: RawRepresentable, Hashable, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let ipv4 = EtherType(rawValue: 0x0800)
    public static let arp = EtherType(rawValue: 0x0806)
    public static let ipv6 = EtherType(rawValue: 0x86DD)
    public static let vlan = EtherType(rawValue: 0x8100)
    /// 802.1ad service tag (Q-in-Q outer VLAN).
    public static let qinq = EtherType(rawValue: 0x88A8)
    public static let mplsUnicast = EtherType(rawValue: 0x8847)
    public static let mplsMulticast = EtherType(rawValue: 0x8848)
    public static let pppoeDiscovery = EtherType(rawValue: 0x8863)
    public static let pppoeSession = EtherType(rawValue: 0x8864)
    public static let lldp = EtherType(rawValue: 0x88CC)
    public static let eapol = EtherType(rawValue: 0x888E)
    /// Transparent Ethernet bridging — an Ethernet frame inside GRE/VXLAN.
    public static let transparentEthernetBridging = EtherType(rawValue: 0x6558)
    public static let erspan = EtherType(rawValue: 0x88BE)
    /// A provider backbone bridge (802.1ah), with an Ethernet frame inside.
    public static let pbb = EtherType(rawValue: 0x88E7)
    /// Cisco VN-Tag.
    public static let vnTag = EtherType(rawValue: 0x8926)
    /// ERSPAN Type III (carried in GRE with EtherType `0x22EB`).
    public static let erspanIII = EtherType(rawValue: 0x22EB)
}

/// The layer that decodes a payload with the given EtherType — shared by every
/// header that carries one (Ethernet, VLAN tags, SLL, GRE, ERSPAN, …).
func etherNextLayerType(for etherType: EtherType) -> LayerType {
    switch etherType {
    case .ipv4: return .ipv4
    case .ipv6: return .ipv6
    case .arp: return .arp
    case .vlan, .qinq: return .vlan
    case .mplsUnicast, .mplsMulticast: return .mpls
    case .pppoeDiscovery, .pppoeSession: return .pppoe
    case .lldp: return .lldp
    case .eapol: return .eapol
    case .transparentEthernetBridging: return .ethernet
    case .erspan, .erspanIII: return .erspan
    case .vnTag: return .vnTag
    case .pbb: return .pbb
    default: return .payload
    }
}

/// An IP protocol number (the IPv4 `protocol` / IPv6 `next header` field).
public struct IPProtocol: RawRepresentable, Hashable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let hopByHop = IPProtocol(rawValue: 0)
    public static let icmp = IPProtocol(rawValue: 1)
    public static let igmp = IPProtocol(rawValue: 2)
    public static let ipv4 = IPProtocol(rawValue: 4)
    /// IPv4-in-IP encapsulation (IANA protocol 4, RFC 2003).
    public static let ipv4Encap = IPProtocol(rawValue: 4)
    public static let tcp = IPProtocol(rawValue: 6)
    public static let udp = IPProtocol(rawValue: 17)
    public static let ipv6 = IPProtocol(rawValue: 41)
    /// IPv6-in-IP encapsulation / 6in4 (IANA protocol 41, RFC 4213).
    public static let ipv6Encap = IPProtocol(rawValue: 41)
    public static let routing = IPProtocol(rawValue: 43)
    public static let fragment = IPProtocol(rawValue: 44)
    public static let gre = IPProtocol(rawValue: 47)
    public static let esp = IPProtocol(rawValue: 50)
    public static let ah = IPProtocol(rawValue: 51)
    public static let icmpv6 = IPProtocol(rawValue: 58)
    public static let noNextHeader = IPProtocol(rawValue: 59)
    public static let destinationOptions = IPProtocol(rawValue: 60)
    public static let ospf = IPProtocol(rawValue: 89)
    public static let etherIP = IPProtocol(rawValue: 97)
    public static let vrrp = IPProtocol(rawValue: 112)
    public static let l2tp = IPProtocol(rawValue: 115)
    public static let sctp = IPProtocol(rawValue: 132)
    public static let udpLite = IPProtocol(rawValue: 136)
}

extension IPProtocol: CustomStringConvertible {
    /// The conventional IANA keyword for well-known protocol numbers, or `nil`
    /// for numbers this library does not name.
    public var name: String? {
        switch self {
        case .hopByHop: return "HOPOPT"
        case .icmp: return "ICMP"
        case .igmp: return "IGMP"
        case .ipv4: return "IPv4"
        case .tcp: return "TCP"
        case .udp: return "UDP"
        case .ipv6: return "IPv6"
        case .routing: return "IPv6-Route"
        case .fragment: return "IPv6-Frag"
        case .gre: return "GRE"
        case .esp: return "ESP"
        case .ah: return "AH"
        case .icmpv6: return "ICMPv6"
        case .noNextHeader: return "IPv6-NoNxt"
        case .destinationOptions: return "IPv6-Opts"
        case .ospf: return "OSPF"
        case .vrrp: return "VRRP"
        case .etherIP: return "ETHERIP"
        case .l2tp: return "L2TP"
        case .sctp: return "SCTP"
        case .udpLite: return "UDPLite"
        default: return nil
        }
    }

    /// The IANA keyword if known, otherwise the bare number (e.g. `"proto-253"`).
    public var description: String { name ?? "proto-\(rawValue)" }
}

extension IPv6 {
    /// The L4 protocol number, under the same name IPv4 uses — so callers can
    /// read the protocol of either IP version uniformly.
    public var proto: IPProtocol { nextHeader }
}

extension Packet {
    /// The L4 protocol number from the packet's IP header (IPv4 `protocol`, or
    /// the final `next header` after walking any IPv6 extension headers), if
    /// the packet has an IP layer.
    ///
    /// This is the raw protocol identity — present even when the library has no
    /// decoder for the protocol, so consumers never have to bucket unrecognized
    /// transports as "other".
    public var ipProtocol: IPProtocol? {
        outermostIPIndex.flatMap { ipProtocol(ofIPLayerAt: $0) }
    }

    func isIP(_ layer: any Layer) -> Bool {
        let type = type(of: layer)
        return type == IPv4.self || type == IPv6.self
    }

    /// The index of the outermost IPv4 or IPv6 layer.
    var outermostIPIndex: Int? {
        layers.firstIndex { isIP($0) }
    }

    /// ``ipProtocol`` for the IP layer at `index`.
    func ipProtocol(ofIPLayerAt index: Int) -> IPProtocol? {
        if let v4 = cast(layers[index], to: IPv4.self) { return v4.proto }
        guard let v6 = cast(layers[index], to: IPv6.self) else { return nil }
        var proto = v6.nextHeader
        for next in layers[(index + 1)...] {
            if let ext = cast(next, to: IPv6HopByHop.self) {
                proto = ext.nextHeader
            } else if let ext = cast(next, to: IPv6Routing.self) {
                proto = ext.nextHeader
            } else if let ext = cast(next, to: IPv6DestinationOptions.self) {
                proto = ext.nextHeader
            } else if let ext = cast(next, to: IPv6Fragment.self) {
                proto = ext.nextHeader
            } else if let ext = cast(next, to: AH.self) {
                proto = ext.nextHeader
            } else {
                break
            }
        }
        return proto
    }
}

/// Layer type identities for the protocols decoded in Phase 3. Ids continue the
/// numbering begun by the built-in ``LayerType/payload`` (0) and
/// ``LayerType/decodeFailure`` (1).
extension LayerType {
    public static let ethernet = LayerType(builtIn: 2, name: "Ethernet", category: .link)
    public static let loopback = LayerType(builtIn: 3, name: "Loopback", category: .link)
    public static let ipv4 = LayerType(builtIn: 4, name: "IPv4", category: .network)
    public static let ipv6 = LayerType(builtIn: 5, name: "IPv6", category: .network)
    public static let arp = LayerType(builtIn: 6, name: "ARP", category: .network)
    public static let tcp = LayerType(builtIn: 7, name: "TCP", category: .transport)
    public static let udp = LayerType(builtIn: 8, name: "UDP", category: .transport)
    public static let icmpv4 = LayerType(builtIn: 9, name: "ICMPv4", category: .transport)
    public static let icmpv6 = LayerType(builtIn: 10, name: "ICMPv6", category: .transport)
    public static let dns = LayerType(builtIn: 11, name: "DNS", category: .application)
    public static let rawIP = LayerType(builtIn: 12, name: "RawIP", category: .network)
    // id 13 is LayerType.tls (declared alongside the TLS layer).

    // Link layers.
    public static let vlan = LayerType(builtIn: 14, name: "802.1Q", category: .link)
    public static let mpls = LayerType(builtIn: 15, name: "MPLS", category: .link)
    public static let llc = LayerType(builtIn: 16, name: "LLC", category: .link)
    public static let stp = LayerType(builtIn: 17, name: "STP", category: .link)
    public static let lldp = LayerType(builtIn: 18, name: "LLDP", category: .link)
    public static let eapol = LayerType(builtIn: 19, name: "EAPOL", category: .link)
    public static let linuxSLL = LayerType(builtIn: 20, name: "LinuxSLL", category: .link)
    public static let pflog = LayerType(builtIn: 21, name: "PFLog", category: .link)

    // Tunnels and encapsulations.
    public static let gre = LayerType(builtIn: 22, name: "GRE", category: .network)
    public static let vxlan = LayerType(builtIn: 23, name: "VXLAN", category: .network)
    public static let etherIP = LayerType(builtIn: 24, name: "EtherIP", category: .network)
    public static let erspan = LayerType(builtIn: 25, name: "ERSPAN", category: .network)
    public static let pppoe = LayerType(builtIn: 26, name: "PPPoE", category: .link)
    public static let ppp = LayerType(builtIn: 27, name: "PPP", category: .link)

    // IP-carried protocols.
    public static let igmp = LayerType(builtIn: 28, name: "IGMP", category: .transport)
    public static let esp = LayerType(builtIn: 29, name: "ESP", category: .transport)
    public static let ah = LayerType(builtIn: 30, name: "AH", category: .transport)
    public static let sctp = LayerType(builtIn: 31, name: "SCTP", category: .transport)
    public static let udpLite = LayerType(builtIn: 32, name: "UDPLite", category: .transport)
    public static let vrrp = LayerType(builtIn: 33, name: "VRRP", category: .transport)

    // UDP applications.
    public static let dhcpv4 = LayerType(builtIn: 34, name: "DHCPv4", category: .application)
    public static let dhcpv6 = LayerType(builtIn: 35, name: "DHCPv6", category: .application)
    public static let ntp = LayerType(builtIn: 36, name: "NTP", category: .application)

    /// The IPv6 fragment extension header (next-header 44).
    public static let ipv6Fragment = LayerType(builtIn: 37, name: "IPv6Fragment", category: .network)

    // Phase 13 breadth.
    public static let cdp = LayerType(builtIn: 38, name: "CDP", category: .link)
    public static let eap = LayerType(builtIn: 39, name: "EAP", category: .link)
    public static let ospf = LayerType(builtIn: 40, name: "OSPF", category: .network)
    public static let radiotap = LayerType(builtIn: 41, name: "Radiotap", category: .link)
    public static let dot11 = LayerType(builtIn: 42, name: "802.11", category: .link)

    // IPv6 extension headers.
    public static let ipv6HopByHop = LayerType(builtIn: 43, name: "IPv6HopByHop", category: .network)
    public static let ipv6Routing = LayerType(builtIn: 44, name: "IPv6Routing", category: .network)
    public static let ipv6DestinationOptions = LayerType(
        builtIn: 45, name: "IPv6DestinationOptions", category: .network)

    // Modern & on-demand protocols.
    public static let quic = LayerType(builtIn: 46, name: "QUIC", category: .application)
    public static let wireGuard = LayerType(builtIn: 47, name: "WireGuard", category: .application)
    public static let radius = LayerType(builtIn: 48, name: "RADIUS", category: .application)
    public static let sip = LayerType(builtIn: 49, name: "SIP", category: .application)
    public static let gtpv1 = LayerType(builtIn: 50, name: "GTPv1", category: .network)
    public static let bfd = LayerType(builtIn: 51, name: "BFD", category: .application)
    public static let syslog = LayerType(builtIn: 52, name: "Syslog", category: .application)
    public static let netflow = LayerType(builtIn: 53, name: "NetFlow", category: .application)
    public static let sflow = LayerType(builtIn: 54, name: "sFlow", category: .application)
    public static let geneve = LayerType(builtIn: 55, name: "Geneve", category: .network)
    public static let l2tp = LayerType(builtIn: 56, name: "L2TP", category: .network)
    public static let rudp = LayerType(builtIn: 57, name: "RUDP", category: .transport)
    public static let dtls = LayerType(builtIn: 58, name: "DTLS", category: .application)
    public static let linuxSLL2 = LayerType(builtIn: 59, name: "LinuxSLL2", category: .link)

    public static let coap = LayerType(builtIn: 61, name: "CoAP", category: .application)
    public static let kerberos = LayerType(builtIn: 62, name: "Kerberos", category: .application)

    public static let vnTag = LayerType(builtIn: 63, name: "VNTag", category: .link)
    public static let pbb = LayerType(builtIn: 64, name: "PBB", category: .link)
    public static let fddi = LayerType(builtIn: 65, name: "FDDI", category: .link)
    public static let nflog = LayerType(builtIn: 66, name: "NFLog", category: .link)

    /// An 802.11 frame whose radiotap header says that its payload is padded to
    /// a multiple of four bytes. Decodes to a ``Dot11`` layer.
    static let dot11Padded = LayerType(builtIn: 60, name: "802.11 (padded)", category: .link)
}

extension LayerType {
    /// Every built-in layer type, in id order (ids `0...highestBuiltInID`).
    /// `LayerTypeIdentityTests` checks this list against the source: every
    /// `LayerType(builtIn:…)` declaration must appear here exactly once.
    public static let allBuiltIn: [LayerType] = [
        .payload, .decodeFailure, .ethernet, .loopback, .ipv4, .ipv6, .arp, .tcp, .udp, .icmpv4,
        .icmpv6, .dns, .rawIP, .tls, .vlan, .mpls, .llc, .stp, .lldp, .eapol, .linuxSLL, .pflog,
        .gre, .vxlan, .etherIP, .erspan, .pppoe, .ppp, .igmp, .esp, .ah, .sctp, .udpLite, .vrrp,
        .dhcpv4, .dhcpv6, .ntp, .ipv6Fragment, .cdp, .eap, .ospf, .radiotap, .dot11,
        .ipv6HopByHop, .ipv6Routing, .ipv6DestinationOptions, .quic, .wireGuard, .radius, .sip,
        .gtpv1, .bfd, .syslog, .netflow, .sflow, .geneve, .l2tp, .rudp, .dtls, .linuxSLL2,
        .dot11Padded, .coap, .kerberos, .vnTag, .pbb, .fddi, .nflog,
    ]
}
