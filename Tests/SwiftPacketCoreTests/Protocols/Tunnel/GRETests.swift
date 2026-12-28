import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("GRE")
struct GRETests: LinkFrameBuilding {
    @Test("a keyed GRE tunnel chains to the inner IPv4 packet")
    func gre() {
        var outer = ProtocolFixtures.ipv4Header
        outer[2] = 0x00
        outer[3] = UInt8(20 + 8 + Self.ipStack.count)  // total length
        outer[9] = 47  // GRE

        let greHeader: [UInt8] = [0x20, 0x00, 0x08, 0x00, 0xCA, 0xFE, 0xBA, 0xBE]
        let packet = Packet.decode(
            Data(outer + greHeader + Self.ipStack), startingAt: .ipv4, using: .standard)

        #expect(packet.summary == "IPv4 | GRE | IPv4 | UDP | DNS")
        let gre = packet.layer(GRE.self)
        #expect(gre?.keyPresent == true)
        #expect(gre?.key == 0xCAFE_BABE)
        #expect(gre?.checksumPresent == false)
        #expect(gre?.protocolType == .ipv4)
    }

    @Test("re-serializing a decoded GRE packet recomputes its checksum")
    func checksumRecomputed() throws {
        let wire = try serializeLayers([
            GRE(checksumPresent: true, protocolType: .ipv4),
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1, destinationPort: 2000), Payload(Data("abcd".utf8)),
        ])
        #expect(internetChecksum(wire) == 0)
        let packet = Packet.decode(wire, startingAt: .gre, using: .standard)
        #expect(try packet.serializedData() == wire)

        let gre = try #require(packet.layer(GRE.self))
        let ipv4 = try #require(packet.layer(IPv4.self))
        let udp = try #require(packet.layer(UDP.self))
        let changed = try serializeLayers([gre, ipv4, udp, Payload(Data("wxyz12".utf8))])
        #expect(internetChecksum(changed) == 0)
    }
}
