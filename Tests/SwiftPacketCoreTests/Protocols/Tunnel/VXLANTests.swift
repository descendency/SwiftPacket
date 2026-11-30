import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("VXLAN")
struct VXLANTests: LinkFrameBuilding {
    @Test("VXLAN over UDP 4789 exposes the inner Ethernet frame")
    func vxlan() {
        let inner = Self.ethernet(type: 0x0800) + Self.ipStack
        let vxlanHeader: [UInt8] = [0x08, 0, 0, 0, 0x00, 0x30, 0x39, 0]  // VNI 12345

        var udp: [UInt8] = [0xC0, 0x00, 0x12, 0xB5]  // 49152 -> 4789
        let udpLength = 8 + vxlanHeader.count + inner.count
        udp += [UInt8(udpLength >> 8), UInt8(udpLength & 0xFF), 0x00, 0x00]

        var outer = ProtocolFixtures.ipv4Header
        let total = 20 + udpLength
        outer[2] = UInt8(total >> 8)
        outer[3] = UInt8(total & 0xFF)

        let packet = Packet.decode(
            Data(outer + udp + vxlanHeader + inner), startingAt: .ipv4, using: .standard)

        #expect(packet.summary == "IPv4 | UDP | VXLAN | Ethernet | IPv4 | UDP | DNS")
        #expect(packet.layer(VXLAN.self)?.vni == 12345)
        #expect(packet.layer(VXLAN.self)?.vniValid == true)
    }
}
