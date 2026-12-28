import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Flow, Endpoint, and connection keys")
struct FlowTests {

    /// The full Ethernet/IPv4/UDP/DNS stack from `ProtocolTests`.
    static func samplePacket() -> Packet {
        let bytes = Data(
            ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader
                + ProtocolFixtures.dnsQuery)
        return Packet.decode(bytes, startingAt: .ethernet, using: .standard)
    }

    @Test("endpoints render in their natural form and round-trip ports")
    func endpoints() {
        #expect(Endpoint(IPv4Address(rawValue: 0xC000_0201)).description == "192.0.2.1")
        #expect(Endpoint(MACAddress([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])!).description
            == "aa:bb:cc:dd:ee:ff")
        let port = Endpoint(port: 443)
        #expect(port.port == 443)
        #expect(port.description == "443")
        #expect(port.kind == .port)
    }

    @Test("packet flows come from the right layers")
    func packetFlows() {
        let packet = Self.samplePacket()

        let link = packet.linkFlow
        #expect(link?.source.description == "bb:bb:bb:bb:bb:bb")
        #expect(link?.destination.description == "aa:aa:aa:aa:aa:aa")

        let network = packet.networkFlow
        #expect(network?.source.description == "192.0.2.1")
        #expect(network?.destination.description == "192.0.2.2")

        let transport = packet.transportFlow
        #expect(transport?.source.port == 49152)
        #expect(transport?.destination.port == 53)
    }

    @Test("a flow and its reverse are distinct but share a canonical form")
    func canonicalization() {
        let forward = Flow(
            source: Endpoint(IPv4Address(rawValue: 0x0A00_0001)),
            destination: Endpoint(IPv4Address(rawValue: 0x0A00_0002)))
        let backward = forward.reversed

        #expect(forward != backward)
        #expect(forward.hashValue != backward.hashValue || forward == backward)  // directional
        // Both directions canonicalize to the same value — the flow-table key.
        #expect(forward.canonical == backward.canonical)

        var table: [Flow: Int] = [:]
        table[forward.canonical, default: 0] += 1
        table[backward.canonical, default: 0] += 1
        #expect(table.count == 1)
        #expect(table.values.first == 2)
    }

    @Test("connection keys fold both directions of a conversation together")
    func connectionKeys() {
        let clientToServer = Self.samplePacket()

        // Synthesize the reverse packet: swap IPs and ports.
        var reverseBytes = ProtocolFixtures.ethernetHeader
        var ip = ProtocolFixtures.ipv4Header
        ip.replaceSubrange(12..<16, with: [0xC0, 0x00, 0x02, 0x02])  // src 192.0.2.2
        ip.replaceSubrange(16..<20, with: [0xC0, 0x00, 0x02, 0x01])  // dst 192.0.2.1
        var udp = ProtocolFixtures.udpHeader
        udp.replaceSubrange(0..<2, with: [0x00, 0x35])  // src port 53
        udp.replaceSubrange(2..<4, with: [0xC0, 0x00])  // dst port 49152
        reverseBytes += ip + udp + ProtocolFixtures.dnsQuery
        let serverToClient = Packet.decode(Data(reverseBytes), startingAt: .ethernet, using: .standard)

        let key1 = clientToServer.connectionKey
        let key2 = serverToClient.connectionKey
        #expect(key1 != nil)
        #expect(key1 == key2)  // same connection, both directions
    }

    @Test("a packet with no IP layer has no network flow or connection key")
    func noNetworkLayer() {
        let arp: [UInt8] = [
            0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xC0, 0x00, 0x02, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x02, 0x02,
        ]
        let packet = Packet.decode(Data(arp), startingAt: .arp, using: .standard)
        #expect(packet.networkFlow == nil)
        #expect(packet.transportFlow == nil)
        #expect(packet.connectionKey == nil)
    }

    @Test("ConnectionKey distinguishes TCP vs UDP on identical endpoints and ports")
    func connectionKeyFiveTuple() {
        let net = Flow(
            source: Endpoint(IPv4Address(10, 0, 0, 1)),
            destination: Endpoint(IPv4Address(10, 0, 0, 2)))
        let ports = Flow(source: Endpoint(port: 50000), destination: Endpoint(port: 443))
        let tcpKey = ConnectionKey(network: net, transport: ports, proto: .tcp)
        let udpKey = ConnectionKey(network: net, transport: ports, proto: .udp)
        #expect(tcpKey != udpKey)
        #expect(tcpKey == ConnectionKey(network: net.reversed, transport: ports.reversed, proto: .tcp))
    }

    @Test("Keys keep what they were made of, in canonical order", arguments: [true, false])
    func connectionKeyRoundTrip(isReversed: Bool) throws {
        let v6 = try (#require(IPv6Address(string: "2001:db8::1")), #require(IPv6Address(string: "fe80::1")))
        let mac = (MACAddress(2, 0, 0, 0, 0, 1), MACAddress(2, 0, 0, 0, 0, 2))
        let networks = [
            Flow(source: Endpoint(IPv4Address(10, 0, 0, 1)), destination: Endpoint(IPv4Address(200, 0, 0, 2))),
            Flow(source: Endpoint(v6.0), destination: Endpoint(v6.1)),
            // Not what a packet produces, but keys can be made from any flow.
            Flow(source: Endpoint(mac.0), destination: Endpoint(mac.1)),
            Flow(source: Endpoint(IPv4Address(10, 0, 0, 1)), destination: Endpoint(v6.1)),
        ]
        let transports = [
            nil, Flow(source: Endpoint(port: 65535), destination: Endpoint(port: 1)),
            Flow(source: Endpoint(mac.0), destination: Endpoint(port: 0)),
        ]
        var keys: Set<ConnectionKey> = []
        for network in networks {
            for transport in transports {
                for proto in [nil, IPProtocol(rawValue: 0), .tcp] {
                    let key = ConnectionKey(
                        network: isReversed ? network.reversed : network,
                        transport: isReversed ? transport?.reversed : transport, proto: proto)
                    #expect(key.network == network)
                    #expect(key.transport == transport)
                    #expect(key.proto == proto)
                    keys.insert(key)
                }
            }
        }
        #expect(keys.count == networks.count * transports.count * 3)
    }

    @Test("Equal addresses are ordered by their ports")
    func connectionKeyBetweenPortsOfOneHost() {
        let host = Endpoint(IPv4Address(127, 0, 0, 1))
        let network = Flow(source: host, destination: host)
        let ports = Flow(source: Endpoint(port: 9), destination: Endpoint(port: 7))
        let key = ConnectionKey(network: network, transport: ports, proto: .tcp)
        #expect(key.transport == ports.reversed)
        #expect(key == ConnectionKey(network: network, transport: ports.reversed, proto: .tcp))
        #expect(key.communityID() == CommunityID.compute(
            proto: .tcp, sourceIP: host.bytes, destinationIP: host.bytes, sourcePort: 9, destinationPort: 7))
    }

    private static func ipv4(_ proto: IPProtocol, from source: UInt8, to destination: UInt8) -> IPv4 {
        IPv4(proto: proto, sourceAddress: IPv4Address(10, 0, 0, source),
             destinationAddress: IPv4Address(10, 0, 0, destination))
    }

    private static func key(_ proto: IPProtocol, from source: UInt8, to destination: UInt8, ports: Flow?) -> ConnectionKey {
        let network = Flow(source: Endpoint(IPv4Address(10, 0, 0, source)),
                           destination: Endpoint(IPv4Address(10, 0, 0, destination)))
        return ConnectionKey(network: network, transport: ports, proto: proto)
    }

    @Test("in a tunnel, a connection key pairs the ports with the IP header around them")
    func tunnelConnectionKeys() throws {
        let ports = Flow(source: Endpoint(port: 40000), destination: Endpoint(port: 443))
        let inner: [any SerializableLayer] = [Self.ipv4(.tcp, from: 3, to: 4), TCP(sourcePort: 40000, destinationPort: 443)]
        let gre: [any SerializableLayer] = [Self.ipv4(.gre, from: 1, to: 2), GRE(protocolType: .ipv4)]
        let vxlan: [any SerializableLayer] = [
            Self.ipv4(.udp, from: 1, to: 2), UDP(sourcePort: 50000, destinationPort: 4789), VXLAN(vni: 1),
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
        ]
        let outer = Self.key(.gre, from: 1, to: 2, ports: nil).network
        for tunnel in [gre, [Self.ipv4(.ipv4, from: 1, to: 2)], vxlan] {
            let packet = Packet.decode(try serializeLayers(tunnel + inner), startingAt: .ipv4, using: .standard)
            let key = Self.key(.tcp, from: 3, to: 4, ports: ports)
            #expect(packet.connectionKey == key, "\(packet.summary)")
            #expect(packet.communityID() == key.communityID(), "\(packet.summary)")
            #expect(packet.networkFlow?.canonical == outer.canonical, "\(packet.summary)")
            #expect(packet.transportFlow == ports, "\(packet.summary)")
        }

        // The first UDP header of this one is the tunnel's own.
        let innerUDP: [any SerializableLayer] = [Self.ipv4(.udp, from: 3, to: 4), UDP(sourcePort: 1, destinationPort: 2)]
        let packet = Packet.decode(try serializeLayers(vxlan + innerUDP), startingAt: .ipv4, using: .standard)
        let tunnelPorts = Flow(source: Endpoint(port: 50000), destination: Endpoint(port: 4789))
        #expect(packet.connectionKey == Self.key(.udp, from: 1, to: 2, ports: tunnelPorts))
    }

    @Test("the enclosing header is found across IP versions and extension headers")
    func mixedVersionTunnelKey() throws {
        let v6Source = try #require(IPv6Address(string: "2001:db8::1"))
        let v6Destination = try #require(IPv6Address(string: "2001:db8::2"))
        let packet = Packet.decode(
            try serializeLayers([
                Self.ipv4(.ipv6, from: 1, to: 2),
                IPv6(nextHeader: .hopByHop, sourceAddress: v6Source, destinationAddress: v6Destination),
                IPv6HopByHop(nextHeader: .tcp, options: Data()), TCP(sourcePort: 40000, destinationPort: 443),
            ]), startingAt: .ipv4, using: .standard)
        #expect(packet.connectionKey == ConnectionKey(
            network: Flow(source: Endpoint(v6Source), destination: Endpoint(v6Destination)),
            transport: Flow(source: Endpoint(port: 40000), destination: Endpoint(port: 443)), proto: .tcp))
    }

    @Test("a tunneled ping has the Community ID of the same ping outside the tunnel")
    func tunneledPingCommunityID() throws {
        let ping: [any SerializableLayer] = [
            Self.ipv4(.icmp, from: 3, to: 4), ICMPv4(echoRequest: true, identifier: 1, sequenceNumber: 1),
        ]
        let bare = Packet.decode(try serializeLayers(ping), startingAt: .ipv4, using: .standard)
        let tunnel: [any SerializableLayer] = [Self.ipv4(.gre, from: 1, to: 2), GRE(protocolType: .ipv4)]
        let tunneled = Packet.decode(try serializeLayers(tunnel + ping), startingAt: .ipv4, using: .standard)
        #expect(tunneled.communityID() != nil)
        #expect(tunneled.communityID() == bare.communityID())
    }

    @Test("a tunnel packet without a transport is keyed by its outermost header")
    func tunnelWithoutTransportKey() throws {
        let wire = try serializeLayers([Self.ipv4(.ipv4, from: 1, to: 2), Self.ipv4(.esp, from: 3, to: 4)])
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        #expect(packet.connectionKey == Self.key(.ipv4, from: 1, to: 2, ports: nil))
    }
}
