import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("LLC / SNAP")
struct LLCTests: LinkFrameBuilding {
    @Test("LLC SNAP with a zero OUI routes by EtherType")
    func llcSNAP() {
        let snap: [UInt8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]
        let bytes = Self.ethernet(type: UInt16(snap.count + Self.ipStack.count))
            + snap + Self.ipStack
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | LLC | IPv4 | UDP | DNS")
        #expect(packet.layer(LLC.self)?.snapType == .ipv4)
    }

    /// An 802.3 frame with a 6-byte LLC body.
    private static let shortFrame = Data([
        1, 0x80, 0xC2, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 6, 0xF0, 0xF0, 0x03, 0x41, 0x42, 0x43,
    ])

    @Test("802.3 frame padding is not part of the LLC payload, and survives re-serializing")
    func framePadding() throws {
        let frame = Self.shortFrame + Data(count: 40)
        let packet = Packet.decode(frame, startingAt: .ethernet, using: .standard)
        #expect(packet.layer(LLC.self)?.payload == Data("ABC".utf8))
        #expect(try packet.serializedData() == frame)
    }

    @Test("the 802.3 length follows a changed payload")
    func lengthFixUp() throws {
        let packet = Packet.decode(Self.shortFrame, startingAt: .ethernet, using: .standard)
        let ethernet = try #require(packet.layer(Ethernet.self))
        let llc = try #require(packet.layer(LLC.self))
        let wire = try serializeLayers([ethernet, llc, Payload(Data(count: 100))])
        #expect(Array(wire[12..<14]) == [0, 103])
        #expect(throws: SerializationError.valueTooLarge(.ethernet, field: "802.3 length")) {
            try serializeLayers([ethernet, llc, Payload(Data(count: 1_500))])
        }
    }
}
