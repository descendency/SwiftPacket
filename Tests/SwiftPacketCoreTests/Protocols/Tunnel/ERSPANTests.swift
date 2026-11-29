import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ERSPAN (Type II and III)")
struct ERSPANTests: LinkFrameBuilding, DocumentationAddresses {
    @Test("GRE carrying ERSPAN II exposes the mirrored Ethernet frame")
    func erspan() {
        let inner = Self.ethernet(type: 0x0800) + Self.ipStack
        let erspanHeader: [UInt8] = [0x10, 0x0A, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05]
        let greHeader: [UInt8] = [0x10, 0x00, 0x88, 0xBE, 0x00, 0x00, 0x00, 0x01]  // seq present

        var outer = ProtocolFixtures.ipv4Header
        outer[2] = 0x00
        outer[3] = UInt8(20 + greHeader.count + erspanHeader.count + inner.count)
        outer[9] = 47

        let packet = Packet.decode(
            Data(outer + greHeader + erspanHeader + inner), startingAt: .ipv4, using: .standard)

        #expect(packet.summary == "IPv4 | GRE | ERSPAN | Ethernet | IPv4 | UDP | DNS")
        let erspan = packet.layer(ERSPAN.self)
        #expect(erspan?.version == 1)
        #expect(erspan?.vlan == 10)
        #expect(erspan?.sessionID == 1)
        #expect(erspan?.index == 5)
    }

    @Test("ERSPAN Type III decodes timestamp, direction, and inner Ethernet")
    func erspanTypeIII() throws {
        let erspan = ERSPAN(
            version: 2,
            vlan: 300,
            cos: 4,
            sessionID: 55,
            timestamp: 0x1122_3344,
            direction: true)
        let gre = GRE(protocolType: .erspanIII, sequenceNumber: 1)
        let outerIP = IPv4(proto: .gre, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let innerEth = Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4)
        let innerIP = IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let innerUDP = UDP(sourcePort: 1234, destinationPort: 5678)

        let wire = try serializeLayers(
            [outerIP, gre, erspan, innerEth, innerIP, innerUDP],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let decoded = try #require(packet.layer(ERSPAN.self))
        #expect(decoded.version == 2)
        #expect(decoded.vlan == 300)
        #expect(decoded.cos == 4)
        #expect(decoded.sessionID == 55)
        #expect(decoded.timestamp == 0x1122_3344)
        #expect(decoded.direction == true)
        #expect(decoded.layerContents.count == 12)
        #expect(packet.layer(Ethernet.self) != nil)
        #expect(packet.layer(UDP.self)?.destinationPort == 5678)
    }
}
