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
}
