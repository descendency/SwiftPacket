import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Spanning Tree (STP BPDU)")
struct STPTests: LinkFrameBuilding {
    @Test("an 802.3 frame chains through LLC to a spanning-tree BPDU")
    func llcSTP() {
        var bpdu: [UInt8] = [0x00, 0x00, 0x00, 0x00, 0x00]  // proto, version, type config, flags
        bpdu += [0x80, 0x00, 0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01]  // root id
        bpdu += [0x00, 0x00, 0x00, 0x04]  // root path cost
        bpdu += [0x80, 0x00, 0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x02]  // bridge id
        bpdu += [0x80, 0x01]  // port id
        bpdu += [0x01, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0F, 0x00]  // timers

        let llc: [UInt8] = [0x42, 0x42, 0x03]
        let bytes = Self.ethernet(type: UInt16(llc.count + bpdu.count)) + llc + bpdu
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | LLC | STP")
        let stp = packet.layer(STP.self)
        #expect(stp?.bpduType == 0)
        #expect(stp?.rootPathCost == 4)
        #expect(stp?.rootMAC?.description == "aa:bb:cc:00:00:01")
        #expect(stp?.bridgeMAC?.description == "aa:bb:cc:00:00:02")
        #expect(stp?.portID == 0x8001)
        #expect(stp?.maxAge == 0x1400)
    }
}
