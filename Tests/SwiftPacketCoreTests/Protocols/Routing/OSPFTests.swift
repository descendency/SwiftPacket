import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("OSPF (v2 and v3)")
struct OSPFTests {
    @Test("OSPFv2 Hello decodes neighbors and DR/BDR, routing from IP proto 89")
    func ospfHello() throws {
        var ospf: [UInt8] = [2, 1, 0, 48]  // version 2, Hello, length 48 (24 hdr + 20 body + 4 neighbor)
        ospf += [1, 1, 1, 1]  // router ID 1.1.1.1
        ospf += [0, 0, 0, 0]  // area ID
        ospf += [0, 0, 0, 0]  // checksum, auth type
        ospf += [0, 0, 0, 0, 0, 0, 0, 0]  // auth data
        ospf += [255, 255, 255, 0]  // network mask /24
        ospf += [0x00, 0x0A, 0x00, 1]  // hello interval 10, options, priority 1
        ospf += [0, 0, 0, 40]  // dead interval 40
        ospf += [10, 0, 0, 1]  // DR
        ospf += [10, 0, 0, 2]  // BDR
        ospf += [2, 2, 2, 2]  // one neighbor

        var ip = ProtocolFixtures.ipv4Header
        ip[9] = 89  // OSPF
        let total = 20 + ospf.count
        ip[2] = UInt8(total >> 8)
        ip[3] = UInt8(total & 0xFF)

        let packet = Packet.decode(Data(ip + ospf), startingAt: .ipv4, using: .standard)
        #expect(packet.summary == "IPv4 | OSPF")
        let hello = try #require(packet.layer(OSPF.self)?.hello)
        #expect(packet.layer(OSPF.self)?.messageTypeName == "Hello")
        #expect(packet.layer(OSPF.self)?.routerID.description == "1.1.1.1")
        #expect(hello.helloInterval == 10)
        #expect(hello.routerDeadInterval == 40)
        #expect(hello.designatedRouter.description == "10.0.0.1")
        #expect(hello.neighbors.map(\.description) == ["2.2.2.2"])
    }

    @Test("SP-38, SP-39, SP-40: OSPFv3, NDP Redirect/RDNSS/DNSSL/RouteInfo, and LLDP typed TLVs")
    func ospfv3NDPAndLLDP() throws {
        // SP-38: OSPFv3 Hello (version=3, type=1, len=40, routerID=2.2.2.2, area=0.0.0.0, cksum=0, instanceID=5, 0)
        let ospf3 = Data([
            3, 1, 0, 40,
            2, 2, 2, 2,
            0, 0, 0, 0,
            0, 0, 5, 0,
            // Hello body: interfaceID=10, priority=1, options24=0x000013, helloInt=10, deadInt=40, DR=1.1.1.1, BDR=0.0.0.0, neighbor=3.3.3.3
            0, 0, 0, 10,
            1, 0x00, 0x00, 0x13,
            0, 10, 0, 40,
            1, 1, 1, 1,
            0, 0, 0, 0,
            3, 3, 3, 3,
        ])
        let ospfLayer = try #require(try OSPFDecoder().decode(ospf3).layer as? OSPF)
        #expect(ospfLayer.version == 3)
        #expect(ospfLayer.instanceID == 5)
        #expect(ospfLayer.helloV3?.interfaceID == 10)
        #expect(ospfLayer.helloV3?.helloInterval == 10)
        #expect(ospfLayer.helloV3?.routerDeadInterval == 40)
        #expect(ospfLayer.helloV3?.neighbors == [IPv4Address(3, 3, 3, 3)])

        // SP-39: NDP RDNSS (25), DNSSL (31), RouteInfo (24), and Redirect (137)
        let dnsServer = try #require(IPv6Address(string: "2001:4860:4860::8888"))
        let rdnssOpt = Data([25, 3, 0, 0, 0, 0, 0x0E, 0x10]) + Data(dnsServer.bytes)
        let dnsslOpt = Data([31, 3, 0, 0, 0, 0, 0x0E, 0x10, 7]) + Data("example".utf8) + Data([3]) + Data("com".utf8) + Data([0, 0, 0, 0])
        let routeOpt = Data([24, 2, 64, 0x08, 0, 0, 0x07, 0x08, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1])
        let raPayload = Data([64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0]) + rdnssOpt + dnsslOpt + routeOpt
        let raICMP = ICMPv6(type: 134, code: 0, payload: raPayload)
        let ra = try #require(raICMP.routerAdvertisement)
        #expect(ra.rdnss.first?.servers == [dnsServer])
        #expect(ra.dnssl.first?.domains == ["example.com"])
        #expect(ra.routes.first?.preference == 1)
        #expect(ra.routes.first?.prefixLength == 64)

        let targetV6 = try #require(IPv6Address(string: "fe80::1"))
        let dstV6 = try #require(IPv6Address(string: "2001:db8::99"))
        let redirPayload = Data([0, 0, 0, 0]) + Data(targetV6.bytes) + Data(dstV6.bytes)
            + Data([2, 1, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        let redir = try #require(ICMPv6(type: 137, code: 0, payload: redirPayload).redirect)
        #expect(redir.targetAddress == targetV6)
        #expect(redir.destinationAddress == dstV6)
        #expect(redir.targetLinkLayerAddress == MACAddress(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF))

        // SP-40: LLDP typed TLVs (System Capabilities, Management Address, Org-Specific)
        func lldpTLV(_ type: UInt8, _ val: [UInt8]) -> Data {
            let hdr = (UInt16(type) << 9) | UInt16(val.count)
            return Data([UInt8(hdr >> 8), UInt8(hdr & 0xFF)]) + Data(val)
        }
        let lldpBytes =
            lldpTLV(1, [4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55])  // Chassis MAC
            + lldpTLV(2, [5] + Array("eth0".utf8))                // Port name
            + lldpTLV(3, [0, 120])                                // TTL 120
            + lldpTLV(7, [0x00, 0x14, 0x00, 0x04])                // Supported: Bridge+Router, Enabled: Bridge
            + lldpTLV(8, [5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 7, 0])   // Mgmt IPv4 10.0.0.1, ifIndex=7
            + lldpTLV(127, [0x00, 0x80, 0xC2, 0x01, 0x00, 0x64])  // IEEE 802.1 PVID=100
            + lldpTLV(0, [])
        let lldp = try #require(try LLDPDecoder().decode(lldpBytes).layer as? LLDP)
        #expect(lldp.chassisIDSubtype == 4)
        #expect(lldp.systemCapabilities?.supportedNames == ["Bridge", "Router"])
        #expect(lldp.systemCapabilities?.enabledNames == ["Bridge"])
        #expect(lldp.managementAddresses.first?.ipv4Address == IPv4Address(10, 0, 0, 1))
        #expect(lldp.managementAddresses.first?.interfaceNumber == 7)
        #expect(lldp.organizationTLVs.first?.oui == 0x0080C2)
        #expect(lldp.typedTLVs.count == 6)
    }

    @Test("the digest after a packet with cryptographic authentication survives serialization")
    func cryptographicDigest() throws {
        var ospf = hexBytes("02010030 01010101 00000000 0000 0002 0000 01 10 00000001")
        ospf += hexBytes("ffffff00 000a0001 00000028 0a000001 0a000002 02020202")
        ospf += Data(repeating: 0xAB, count: 16)
        var ip = ProtocolFixtures.ipv4Header
        ip[9] = 89
        ip[3] = UInt8(20 + ospf.count)
        let packet = Packet.decode(Data(ip) + ospf, startingAt: .ipv4, using: .standard)
        #expect(packet.layer(OSPF.self)?.hello?.neighbors.count == 1)
        let serialized = try packet.serializedData()
        #expect(serialized.dropFirst(20) == ospf)
        #expect(serialized[3] == UInt8(20 + ospf.count))
    }
}
