import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("EtherIP")
struct EtherIPTests: LinkFrameBuilding {
    @Test("EtherIP (IP protocol 97) exposes the inner Ethernet frame")
    func etherIP() {
        let inner = Self.ethernet(type: 0x0800) + Self.ipStack
        var outer = ProtocolFixtures.ipv4Header
        outer[2] = 0x00
        outer[3] = UInt8(min(20 + 2 + inner.count, 255))
        outer[9] = 97

        let packet = Packet.decode(
            Data(outer + [0x30, 0x00] + inner), startingAt: .ipv4, using: .standard)
        #expect(packet.summary == "IPv4 | EtherIP | Ethernet | IPv4 | UDP | DNS")
        #expect(packet.layer(EtherIP.self)?.version == 3)
    }
}
