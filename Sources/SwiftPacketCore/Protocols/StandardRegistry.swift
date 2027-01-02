import Foundation

/// Dispatches `DLT_RAW` captures (a bare IP packet with no link header) to the
/// IPv4 or IPv6 decoder based on the version nibble. Adds no layer of its own;
/// it returns the underlying IP decoder's result directly.
public struct RawIPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let version = (data.first ?? 0) >> 4
        switch version {
        case 4: return try IPv4Decoder().decode(data)
        case 6: return try IPv6Decoder().decode(data)
        default:
            throw DecodingError.invalidValue(field: "IP version", value: UInt64(version))
        }
    }
}

// MARK: - Standard routing tables

/// The standard UDP port routes, in precedence order. This list and the
/// standard sniffers below are the table form of
/// `UDPDecoder.nextLayerType(source:destination:payload:)`, which the
/// decoders use as a static fast path while a registry's UDP table is
/// unmodified; `RoutingTableTests` checks the two agree for every port pair.
let standardUDPPortRoutes: [PortRoute] = [
    PortRoute(port: 53, layerType: .dns),
    PortRoute(port: 5353, layerType: .dns),
    PortRoute(port: 5355, layerType: .dns),
    PortRoute(port: 137, layerType: .dns),
    PortRoute(port: 67, layerType: .dhcpv4),
    PortRoute(port: 68, layerType: .dhcpv4),
    PortRoute(port: 546, layerType: .dhcpv6),
    PortRoute(port: 547, layerType: .dhcpv6),
    PortRoute(port: 123, layerType: .ntp),
    PortRoute(port: 4789, match: .destination, layerType: .vxlan),
    PortRoute(port: 6081, match: .destination, layerType: .geneve),
    PortRoute(port: 1701, layerType: .l2tp),
    // 443 claims the port but leaves the decision to the QUIC and DTLS
    // sniffers (anything else on 443 is opaque payload).
    PortRoute(port: 443, layerType: .payload),
    PortRoute(port: 51820, layerType: .wireGuard),
    PortRoute(port: 1812, layerType: .radius),
    PortRoute(port: 1813, layerType: .radius),
    PortRoute(port: 1645, layerType: .radius),
    PortRoute(port: 1646, layerType: .radius),
    PortRoute(port: 5060, layerType: .sip),
    PortRoute(port: 5683, layerType: .coap),
    PortRoute(port: 88, layerType: .kerberos),
    PortRoute(port: 2152, layerType: .gtpv1),
    PortRoute(port: 3784, match: .destination, layerType: .bfd),
    PortRoute(port: 4784, match: .destination, layerType: .bfd),
    PortRoute(port: 514, match: .destination, layerType: .syslog),
    PortRoute(port: 2055, match: .destination, layerType: .netflow),
    PortRoute(port: 4739, match: .destination, layerType: .netflow),
    PortRoute(port: 6343, match: .destination, layerType: .sflow),
]

/// The standard UDP sniffers: QUIC long headers, then DTLS records, both on
/// any port.
let standardUDPSniffers: [PayloadSniffer] = [
    PayloadSniffer(
        name: "quic", layerType: .quic, phase: .afterPortRoutes, builtInID: 1,
        matches: { payload, source, destination in
            QUICDecoder.looksLikeQUIC(payload, onItsPort: source == 443 || destination == 443)
        }),
    PayloadSniffer(
        name: "dtls", layerType: .dtls, phase: .afterPortRoutes, builtInID: 2,
        matches: { payload, _, _ in DTLSDecoder.looksLikeDTLSRecord(payload) }),
]

/// The standard TCP sniffer: a TLS record header on any port.
let standardTCPSniffers: [PayloadSniffer] = [
    PayloadSniffer(
        name: "tls", layerType: .tls, phase: .afterPortRoutes, builtInID: 3,
        matches: { payload, _, _ in TLSDecoder.looksLikeTLSRecord(payload) })
]

extension DecoderRegistry {
    /// A registry wired for the protocols SwiftPacket decodes, with link-type
    /// mappings for Ethernet, loopback, and raw-IP captures, and the standard
    /// EtherType, IP protocol, UDP/TCP port, and sniffer routes.
    ///
    /// It is a value: copy it and customize the copy (see
    /// <doc:ExtendingDecoding>); `standard` itself never changes.
    public static let standard = DecoderRegistry(includingStandardDecoders: true)
}

/// What ``DecoderRegistry/standard`` is made of. Looking something up touches
/// no reference count, so any number of threads can decode at once.
enum StandardDecoders {
    static let layerTypes: [LayerType] = registrations.map(\.type)

    @inline(__always)
    static func decoder(for type: LayerType) -> (any LayerDecoder)? {
        guard type.id >= 0, type.id <= LayerType.highestBuiltInID else { return nil }
        return table[type.id]
    }

    /// The decoder for each built-in layer type, by id. Never freed.
    nonisolated(unsafe) private static let table: UnsafePointer<(any LayerDecoder)?> = {
        let count = LayerType.highestBuiltInID + 1
        let table = UnsafeMutablePointer<(any LayerDecoder)?>.allocate(capacity: count)
        table.initialize(repeating: nil, count: count)
        for (type, decoder) in registrations { table[type.id] = decoder }
        return UnsafePointer(table)
    }()

    static func initialLayerType(for link: LinkType) -> LayerType? {
        switch link {
        case .ethernet: return .ethernet
        case .null: return .loopback
        case .loop: return .loopback
        case .raw: return .rawIP
        case .linuxSLL: return .linuxSLL
        case .linuxSLL2: return .linuxSLL2
        case .pflog: return .pflog
        case .ipv4: return .ipv4
        case .ipv6: return .ipv6
        case .ppp, .pppSerial: return .ppp
        case .fddi: return .fddi
        case .nflog: return .nflog
        case .ieee80211: return .dot11
        case .ieee80211Radio: return .radiotap
        default: return nil
        }
    }

    private static let registrations: [(type: LayerType, decoder: any LayerDecoder)] = {
        var all: [(type: LayerType, decoder: any LayerDecoder)] = []
        func register(_ type: LayerType, _ decoder: any LayerDecoder) { all.append((type, decoder)) }

        register(.ethernet, EthernetDecoder())
        register(.loopback, LoopbackDecoder())
        register(.rawIP, RawIPDecoder())
        register(.ipv4, IPv4Decoder())
        register(.ipv6, IPv6Decoder())
        register(.arp, ARPDecoder())
        register(.tcp, TCPDecoder())
        register(.udp, UDPDecoder())
        register(.icmpv4, ICMPv4Decoder())
        register(.icmpv6, ICMPv6Decoder())
        register(.dns, DNSDecoder())
        register(.tls, TLSDecoder())

        // Link layers.
        register(.vlan, Dot1QDecoder())
        register(.mpls, MPLSDecoder())
        register(.llc, LLCDecoder())
        register(.stp, STPDecoder())
        register(.lldp, LLDPDecoder())
        register(.eapol, EAPOLDecoder())
        register(.linuxSLL, LinuxSLLDecoder())
        register(.linuxSLL2, LinuxSLL2Decoder())
        register(.pflog, PFLogDecoder())
        register(.vnTag, VNTagDecoder())
        register(.pbb, PBBDecoder())
        register(.fddi, FDDIDecoder())
        register(.nflog, NFLogDecoder())

        // Tunnels.
        register(.gre, GREDecoder())
        register(.vxlan, VXLANDecoder())
        register(.etherIP, EtherIPDecoder())
        register(.erspan, ERSPANDecoder())
        register(.pppoe, PPPoEDecoder())
        register(.ppp, PPPDecoder())

        // IP-carried protocols & IPv6 extension headers.
        register(.igmp, IGMPDecoder())
        register(.ipv6HopByHop, IPv6HopByHopDecoder())
        register(.ipv6Routing, IPv6RoutingDecoder())
        register(.ipv6Fragment, IPv6FragmentDecoder())
        register(.ipv6DestinationOptions, IPv6DestinationOptionsDecoder())
        register(.ospf, OSPFDecoder())

        // Enterprise / discovery.
        register(.cdp, CDPDecoder())
        register(.eap, EAPDecoder())

        // Wireless.
        register(.radiotap, RadiotapDecoder())
        register(.dot11, Dot11Decoder())
        register(.dot11Padded, Dot11Decoder(isPadded: true))
        register(.esp, ESPDecoder())
        register(.ah, AHDecoder())
        register(.sctp, SCTPDecoder())
        register(.udpLite, UDPLiteDecoder())
        register(.vrrp, VRRPDecoder())

        // UDP applications & modern/on-demand protocols.
        register(.dhcpv4, DHCPv4Decoder())
        register(.dhcpv6, DHCPv6Decoder())
        register(.ntp, NTPDecoder())
        register(.quic, QUICDecoder())
        register(.wireGuard, WireGuardDecoder())
        register(.radius, RADIUSDecoder())
        register(.sip, SIPDecoder())
        register(.coap, CoAPDecoder())
        register(.kerberos, KerberosDecoder())
        register(.gtpv1, GTPv1Decoder())
        register(.bfd, BFDDecoder())
        register(.syslog, SyslogDecoder())
        register(.netflow, NetFlowDecoder())
        register(.sflow, SFlowDecoder())
        register(.geneve, GeneveDecoder())
        register(.l2tp, L2TPDecoder())
        register(.rudp, RUDPDecoder())
        register(.dtls, DTLSDecoder())
        return all
    }()
}
