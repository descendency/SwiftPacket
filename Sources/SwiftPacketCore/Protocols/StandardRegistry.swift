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
    PortRoute(port: 5060, layerType: .sip),
    PortRoute(port: 2152, layerType: .gtpv1),
    PortRoute(port: 3784, match: .destination, layerType: .bfd),
    PortRoute(port: 4784, match: .destination, layerType: .bfd),
    PortRoute(port: 514, match: .destination, layerType: .syslog),
    PortRoute(port: 2055, match: .destination, layerType: .netflow),
    PortRoute(port: 6343, match: .destination, layerType: .sflow),
]

/// The standard UDP sniffers: QUIC long headers on port 443, then DTLS
/// records on any port.
let standardUDPSniffers: [PayloadSniffer] = [
    PayloadSniffer(
        name: "quic", layerType: .quic, phase: .afterPortRoutes, builtInID: 1,
        matches: { payload, source, destination in
            (source == 443 || destination == 443) && QUICDecoder.looksLikeQUICLongHeader(payload)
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
    public static let standard: DecoderRegistry = {
        var registry = DecoderRegistry()

        registry.register(.ethernet, decoder: EthernetDecoder())
        registry.register(.loopback, decoder: LoopbackDecoder())
        registry.register(.rawIP, decoder: RawIPDecoder())
        registry.register(.ipv4, decoder: IPv4Decoder())
        registry.register(.ipv6, decoder: IPv6Decoder())
        registry.register(.arp, decoder: ARPDecoder())
        registry.register(.tcp, decoder: TCPDecoder())
        registry.register(.udp, decoder: UDPDecoder())
        registry.register(.icmpv4, decoder: ICMPv4Decoder())
        registry.register(.icmpv6, decoder: ICMPv6Decoder())
        registry.register(.dns, decoder: DNSDecoder())
        registry.register(.tls, decoder: TLSDecoder())

        // Link layers.
        registry.register(.vlan, decoder: Dot1QDecoder())
        registry.register(.mpls, decoder: MPLSDecoder())
        registry.register(.llc, decoder: LLCDecoder())
        registry.register(.stp, decoder: STPDecoder())
        registry.register(.lldp, decoder: LLDPDecoder())
        registry.register(.eapol, decoder: EAPOLDecoder())
        registry.register(.linuxSLL, decoder: LinuxSLLDecoder())
        registry.register(.linuxSLL2, decoder: LinuxSLL2Decoder())
        registry.register(.pflog, decoder: PFLogDecoder())

        // Tunnels.
        registry.register(.gre, decoder: GREDecoder())
        registry.register(.vxlan, decoder: VXLANDecoder())
        registry.register(.etherIP, decoder: EtherIPDecoder())
        registry.register(.erspan, decoder: ERSPANDecoder())
        registry.register(.pppoe, decoder: PPPoEDecoder())
        registry.register(.ppp, decoder: PPPDecoder())

        // IP-carried protocols & IPv6 extension headers.
        registry.register(.igmp, decoder: IGMPDecoder())
        registry.register(.ipv6HopByHop, decoder: IPv6HopByHopDecoder())
        registry.register(.ipv6Routing, decoder: IPv6RoutingDecoder())
        registry.register(.ipv6Fragment, decoder: IPv6FragmentDecoder())
        registry.register(.ipv6DestinationOptions, decoder: IPv6DestinationOptionsDecoder())
        registry.register(.ospf, decoder: OSPFDecoder())

        // Enterprise / discovery.
        registry.register(.cdp, decoder: CDPDecoder())
        registry.register(.eap, decoder: EAPDecoder())

        // Wireless.
        registry.register(.radiotap, decoder: RadiotapDecoder())
        registry.register(.dot11, decoder: Dot11Decoder())
        registry.register(.esp, decoder: ESPDecoder())
        registry.register(.ah, decoder: AHDecoder())
        registry.register(.sctp, decoder: SCTPDecoder())
        registry.register(.udpLite, decoder: UDPLiteDecoder())
        registry.register(.vrrp, decoder: VRRPDecoder())

        // UDP applications & modern/on-demand protocols.
        registry.register(.dhcpv4, decoder: DHCPv4Decoder())
        registry.register(.dhcpv6, decoder: DHCPv6Decoder())
        registry.register(.ntp, decoder: NTPDecoder())
        registry.register(.quic, decoder: QUICDecoder())
        registry.register(.wireGuard, decoder: WireGuardDecoder())
        registry.register(.radius, decoder: RADIUSDecoder())
        registry.register(.sip, decoder: SIPDecoder())
        registry.register(.gtpv1, decoder: GTPv1Decoder())
        registry.register(.bfd, decoder: BFDDecoder())
        registry.register(.syslog, decoder: SyslogDecoder())
        registry.register(.netflow, decoder: NetFlowDecoder())
        registry.register(.sflow, decoder: SFlowDecoder())
        registry.register(.geneve, decoder: GeneveDecoder())
        registry.register(.l2tp, decoder: L2TPDecoder())
        registry.register(.rudp, decoder: RUDPDecoder())
        registry.register(.dtls, decoder: DTLSDecoder())

        registry.mapLink(.ethernet, to: .ethernet)
        registry.mapLink(.null, to: .loopback)
        registry.mapLink(.loop, to: .loopback)
        registry.mapLink(.raw, to: .rawIP)
        registry.mapLink(.linuxSLL, to: .linuxSLL)
        registry.mapLink(.linuxSLL2, to: .linuxSLL2)
        registry.mapLink(.pflog, to: .pflog)
        registry.mapLink(.ieee80211, to: .dot11)
        registry.mapLink(.ieee80211Radio, to: .radiotap)

        registry.usesStandardFastPath = true
        return registry
    }()
}
