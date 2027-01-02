import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ERSPAN (Type I, II and III)")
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

    @Test("The mirrored frame of ERSPAN Type I follows GRE directly")
    func erspanTypeI() throws {
        let wire = try serializeLayers(
            [
                IPv4(proto: .gre, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                GRE(protocolType: .erspan),
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                UDP(sourcePort: 1234, destinationPort: 5678),
            ], options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        #expect(packet.summary == "IPv4 | GRE | Ethernet | IPv4 | UDP")
        #expect(packet.layer(Ethernet.self)?.source == Self.macB)
        #expect(packet.layer(UDP.self)?.destinationPort == 5678)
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

    @Test("the Type III frame type selects Ethernet, IP or opaque data")
    func typeIIIFrameType() throws {
        let inner = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1000, destinationPort: 2000), Payload(Data("abcd".utf8)),
        ])
        func summary(frameType: UInt8, _ frame: Data) -> String {
            let header = Data([0x20, 0, 0, 1, 0, 0, 0, 0, 0, 0, frameType << 2, 0])
            return Packet.decode(header + frame, startingAt: .erspan, using: .standard).summary
        }
        #expect(summary(frameType: 2, inner) == "ERSPAN | IPv4 | UDP | Payload")
        #expect(summary(frameType: 1, inner) == "ERSPAN | Payload")
        let ethernet = Data([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00])
        #expect(summary(frameType: 0, ethernet + inner) == "ERSPAN | Ethernet | IPv4 | UDP | Payload")
    }
}
