import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("MPLS")
struct MPLSTests: LinkFrameBuilding {
    @Test("an MPLS stack decodes labels and finds the IP payload by nibble")
    func mpls() {
        // Two labels: 100 (not bottom), 200 (bottom of stack).
        let entry1: [UInt8] = [0x00, 0x06, 0x40, 0x40]
        let entry2: [UInt8] = [0x00, 0x0C, 0x81, 0x3F]
        let bytes = Self.ethernet(type: 0x8847) + entry1 + entry2 + Self.ipStack
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | MPLS | IPv4 | UDP | DNS")
        let mpls = packet.layer(MPLS.self)
        #expect(mpls?.labels.map(\.label) == [100, 200])
        #expect(mpls?.labels.last?.bottomOfStack == true)
        #expect(mpls?.labels.first?.bottomOfStack == false)
        #expect(mpls?.labels.last?.ttl == 0x3F)
    }
}
