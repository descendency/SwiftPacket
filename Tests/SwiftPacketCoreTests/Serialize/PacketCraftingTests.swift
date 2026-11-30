import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Packet crafting — public initializers, tunnels, checksummed serialization")
struct PacketCraftingTests: DocumentationAddresses {
    @Test("Craft packets from scratch with public initializers, including tunneled VXLAN checksums")
    func packetCraftingAndTunnels() throws {
        let macA = MACAddress(string: "aa:bb:cc:dd:ee:01")!
        let macB = MACAddress(string: "AA-BB-CC-DD-EE-02")!
        let v4A = IPv4Address(10, 0, 0, 1)
        let v4B = IPv4Address(10, 0, 0, 2)
        let v6A = IPv6Address(string: "2001:db8::1")!
        let v6B = IPv6Address(string: "2001:db8::2")!

        // VXLAN tunnel: outer IPv4/UDP + inner IPv6/TCP.
        let bytes = try serializeLayers([
            Ethernet(destination: macB, source: macA, etherType: .ipv4),
            IPv4(proto: .udp, sourceAddress: v4A, destinationAddress: v4B),
            UDP(sourcePort: 55555, destinationPort: 4789),
            VXLAN(vni: 42),
            Ethernet(destination: macA, source: macB, etherType: .ipv6),
            IPv6(nextHeader: .tcp, sourceAddress: v6A, destinationAddress: v6B),
            TCP(sourcePort: 12345, destinationPort: 443, syn: true),
            Payload(Data("hi".utf8)),
        ])

        let packet = Packet.decode(bytes, startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | IPv4 | UDP | VXLAN | Ethernet | IPv6 | TCP | Payload")
        #expect(packet.layers(ofType: Ethernet.self).count == 2)
        #expect(packet.lastLayer(IPv6.self)?.sourceAddress == v6A)
        #expect(packet.isNetworkChecksumValid == true)
        #expect(packet.isTransportChecksumValid == true)

        // Outer UDP checksum must ALSO validate against outer IPv4.
        let outerUDP = try #require(packet.layer(UDP.self))
        #expect(outerUDP.isChecksumValid(source: v4A, destination: v4B))
        // Inner TCP checksum must validate against inner IPv6.
        let innerTCP = try #require(packet.layer(TCP.self))
        #expect(innerTCP.isChecksumValid(source: v6A, destination: v6B))

        // StackDecoder must agree on inner IPv6 checksum validity.
        var stack = DecodedStack()
        StackDecoder().decode(bytes, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == true)
    }

    @Test("ICMPv4 and ICMPv6 craft, serialize with checksums, and validate; UDP/IPv6 rejects zero checksum")
    func icmpAndUDPv6Checksums() throws {
        let icmp4Bytes = try serializeLayers([
            IPv4(proto: .icmp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            ICMPv4(echoRequest: true, identifier: 0x1234, sequenceNumber: 1),
            Payload(Data("ping".utf8)),
        ])
        let p4 = Packet.decode(icmp4Bytes, startingAt: .ipv4, using: .standard)
        #expect(p4.isTransportChecksumValid == true)

        let v6A = IPv6Address(string: "fe80::1")!
        let v6B = IPv6Address(string: "fe80::2")!
        let icmp6Bytes = try serializeLayers([
            IPv6(nextHeader: .icmpv6, sourceAddress: v6A, destinationAddress: v6B),
            ICMPv6(type: 128, code: 0),
            Payload(Data([0, 1, 0, 2, 0xDE, 0xAD])),
        ])
        let p6 = Packet.decode(icmp6Bytes, startingAt: .ipv6, using: .standard)
        #expect(p6.isTransportChecksumValid == true)

        // UDP over IPv6 with checksum == 0 must be invalid per RFC 8200.
        let zeroUDP6 = try serializeLayers(
            [
                IPv6(nextHeader: .udp, sourceAddress: v6A, destinationAddress: v6B),
                UDP(sourcePort: 1000, destinationPort: 2000, checksum: 0),
                Payload(Data([1, 2, 3, 4])),
            ], options: SerializeOptions(fixLengths: true, computeChecksums: false))
        let decodedZero = Packet.decode(zeroUDP6, startingAt: .ipv6, using: .standard)
        #expect(decodedZero.isTransportChecksumValid == false)
    }

    @Test("Crafted DNS, DHCPv4, DHCPv6, NTP, MPLS, LLC, IGMP, IPsec, UDPLite, VRRP, GTPv1 serialize cleanly")
    func extendedSerializationRoundTrips() throws {
        // DNS
        let dns = DNS(
            id: 0xABCD, isResponse: true, opcode: 0, authoritativeAnswer: true,
            recursionDesired: true, recursionAvailable: true, responseCode: 0,
            questions: [DNSQuestion(name: "swift.org", type: 1, recordClass: 1)],
            answers: [
                DNSResourceRecord(
                    name: "swift.org", type: 1, recordClass: 1, ttl: 300,
                    rdata: Data([198, 51, 100, 1]))
            ])
        let dnsWire = try serializeLayers([dns])
        let decodedDNS = try #require(
            Packet.decode(dnsWire, startingAt: .dns, using: .standard).layer(DNS.self))
        #expect(decodedDNS.id == 0xABCD)
        #expect(decodedDNS.questions.first?.name == "swift.org")
        #expect(decodedDNS.answers.first?.ipv4 == IPv4Address(198, 51, 100, 1))

        // DHCPv4
        let dhcp4 = DHCPv4(
            op: 1, transactionID: 0x1234_5678,
            clientHardwareAddress: Data(Self.macA.bytes),
            options: [
                DHCPOption(code: 53, value: Data([1])),  // Discover
                DHCPOption(code: 50, value: Data([192, 168, 1, 50])),
            ])
        let dhcp4Wire = try serializeLayers([dhcp4])
        let decodedDHCP4 = try #require(
            Packet.decode(dhcp4Wire, startingAt: .dhcpv4, using: .standard).layer(DHCPv4.self))
        #expect(decodedDHCP4.transactionID == 0x1234_5678)
        #expect(decodedDHCP4.messageType == 1)
        #expect(decodedDHCP4.requestedAddress == IPv4Address(192, 168, 1, 50))

        // DHCPv6
        let dhcp6 = DHCPv6(
            messageType: 1, transactionID: 0x00AB_CDEF,
            options: [DHCPv6Option(code: 1, value: Data([0, 3, 0, 1, 0xAA, 0xBB]))])
        let dhcp6Wire = try serializeLayers([dhcp6])
        let decodedDHCP6 = try #require(
            Packet.decode(dhcp6Wire, startingAt: .dhcpv6, using: .standard).layer(DHCPv6.self))
        #expect(decodedDHCP6.messageType == 1)
        #expect(decodedDHCP6.transactionID == 0x00AB_CDEF)
        #expect(decodedDHCP6.options.first?.code == 1)

        // NTP
        let ntp = NTP(leapIndicator: 0, version: 4, mode: 3, stratum: 2, poll: 6, precision: -20)
        let ntpWire = try serializeLayers([ntp])
        let decodedNTP = try #require(
            Packet.decode(ntpWire, startingAt: .ntp, using: .standard).layer(NTP.self))
        #expect(decodedNTP.version == 4 && decodedNTP.mode == 3 && decodedNTP.stratum == 2)
        #expect(decodedNTP.precision == -20)

        // MPLS -> IPv4
        let mpls = MPLS(labels: [
            MPLSLabel(label: 100, trafficClass: 3, bottomOfStack: false, ttl: 64),
            MPLSLabel(label: 200, trafficClass: 0, bottomOfStack: true, ttl: 63),
        ])
        let mplsWire = try serializeLayers(
            [mpls, IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)],
            options: .init(fixLengths: true, computeChecksums: true))
        let mplsPkt = Packet.decode(mplsWire, startingAt: .mpls, using: .standard)
        #expect(mplsPkt.layer(MPLS.self)?.labels.map(\.label) == [100, 200])
        #expect(mplsPkt.layer(IPv4.self)?.sourceAddress == Self.ipA)

        // LLC + SNAP -> IPv4
        let llc = LLC(dsap: 0xAA, ssap: 0xAA, control: 0x03, oui: 0x000000, snapType: .ipv4)
        let llcWire = try serializeLayers(
            [llc, IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)],
            options: .init(fixLengths: true, computeChecksums: true))
        let llcPkt = Packet.decode(llcWire, startingAt: .llc, using: .standard)
        #expect(llcPkt.layer(LLC.self)?.oui == 0)
        #expect(llcPkt.layer(IPv4.self) != nil)

        // IGMP with checksum
        let igmp = IGMP(type: 0x11, maxResponseTime: 100, groupAddress: IPv4Address(224, 0, 0, 1))
        let igmpWire = try serializeLayers(
            [igmp], options: .init(fixLengths: true, computeChecksums: true))
        let decodedIGMP = try #require(
            Packet.decode(igmpWire, startingAt: .igmp, using: .standard).layer(IGMP.self))
        #expect(decodedIGMP.type == 0x11 && decodedIGMP.groupAddress == IPv4Address(224, 0, 0, 1))
        #expect(internetChecksum(igmpWire) == 0)

        // ESP & AH
        let esp = ESP(spi: 0xDEAD_BEEF, sequenceNumber: 42)
        let espWire = try serializeLayers([esp, Payload(Data([1, 2, 3, 4]))])
        let decodedESP = try #require(
            Packet.decode(espWire, startingAt: .esp, using: .standard).layer(ESP.self))
        #expect(decodedESP.spi == 0xDEAD_BEEF && decodedESP.sequenceNumber == 42)

        let ah = AH(
            nextHeader: .udp, spi: 0x1111_2222, sequenceNumber: 9,
            icv: Data(repeating: 0xAA, count: 12))
        let ahWire = try serializeLayers([
            IPv4(proto: .ah, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
            ah,
            UDP(sourcePort: 10, destinationPort: 20),
        ])
        let ahPkt = Packet.decode(ahWire, startingAt: .ipv4, using: .standard)
        #expect(ahPkt.layer(AH.self)?.spi == 0x1111_2222)
        #expect(ahPkt.layer(UDP.self)?.destinationPort == 20)

        // UDPLite with partial-coverage checksum
        let udpLite = UDPLite(sourcePort: 4000, destinationPort: 5000, checksumCoverage: 8)
        let udpLiteWire = try serializeLayers(
            [
                IPv4(proto: .udpLite, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                udpLite, Payload(Data("payload".utf8)),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        let decodedUL = try #require(
            Packet.decode(udpLiteWire, startingAt: .ipv4, using: .standard).layer(UDPLite.self))
        #expect(decodedUL.checksumCoverage == 8 && decodedUL.checksum != 0)

        // VRRP with checksum
        let vrrp = VRRP(
            version: 2, type: 1, virtualRouterID: 51, priority: 200,
            advertisementInterval: 1,
            addresses: [IPv4Address(192, 0, 2, 1)])
        let vrrpWire = try serializeLayers(
            [vrrp], options: .init(fixLengths: true, computeChecksums: true))
        let decodedVRRP = try #require(
            Packet.decode(vrrpWire, startingAt: .vrrp, using: .standard).layer(VRRP.self))
        #expect(decodedVRRP.virtualRouterID == 51 && decodedVRRP.priority == 200)
        #expect(internetChecksum(vrrpWire) == 0)

        // IPv6Fragment
        let v6Frag = IPv6Fragment(
            nextHeader: .udp, fragmentOffset: 4, moreFragments: true, identification: 0x5566_7788)
        let v6FragWire = try serializeLayers([v6Frag, Payload(Data([1, 2, 3, 4]))])
        let decodedFrag = try #require(
            Packet.decode(v6FragWire, startingAt: .ipv6Fragment, using: .standard)
                .layer(IPv6Fragment.self))
        #expect(decodedFrag.fragmentOffset == 4 && decodedFrag.moreFragments)
        #expect(decodedFrag.identification == 0x5566_7788)

        // GTPv1 -> inner IPv4
        let gtp = GTPv1(messageType: 0xFF, teid: 0x0001_0203)
        let gtpWire = try serializeLayers(
            [gtp, IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)],
            options: .init(fixLengths: true, computeChecksums: true))
        let gtpPkt = Packet.decode(gtpWire, startingAt: .gtpv1, using: .standard)
        #expect(gtpPkt.layer(GTPv1.self)?.teid == 0x0001_0203)
        #expect(gtpPkt.layer(IPv4.self)?.destinationAddress == Self.ipB)
    }
}
