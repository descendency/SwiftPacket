import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("802.1Q VLAN and Q-in-Q")
struct VLANTests: LinkFrameBuilding {
    @Test("a VLAN-tagged frame decodes tag fields and chains inward")
    func vlan() {
        let bytes = Self.ethernet(type: 0x8100)
            + [0x60, 0x0A, 0x08, 0x00]  // prio 3, vid 10, inner IPv4
            + Self.ipStack
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | 802.1Q | IPv4 | UDP | DNS")
        let tag = packet.layer(Dot1Q.self)
        #expect(tag?.vlanID == 10)
        #expect(tag?.priority == 3)
        #expect(tag?.dropEligible == false)
        #expect(packet.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("Q-in-Q double tagging chains through two VLAN layers")
    func qinq() {
        let bytes = Self.ethernet(type: 0x88A8)
            + [0x00, 0x64, 0x81, 0x00]  // outer vid 100
            + [0x00, 0x0A, 0x08, 0x00]  // inner vid 10
            + Self.ipStack
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | 802.1Q | 802.1Q | IPv4 | UDP | DNS")
        let tags = packet.layers.compactMap { $0 as? Dot1Q }
        #expect(tags.map(\.vlanID) == [100, 10])
    }

    @Test("a tagged 802.3 length limits the LLC payload and is fixed up")
    func lengthFramedPayload() throws {
        let tagged = Data([0, 5, 0, 6, 0xF0, 0xF0, 0x03, 0x41, 0x42, 0x43]) + Data(count: 36)
        let packet = Packet.decode(tagged, startingAt: .vlan, using: .standard)
        let llc = try #require(packet.layer(LLC.self))
        #expect(llc.payload == Data("ABC".utf8))
        let tag = try #require(packet.layer(Dot1Q.self))
        let wire = try serializeLayers([tag, llc, Payload(Data(count: 100))])
        #expect(Array(wire[2..<4]) == [0, 103])
    }
}
