import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("PPPoE and PPP")
struct PPPoETests: LinkFrameBuilding {
    @Test("a PPPoE session frame chains through PPP to IPv4")
    func pppoe() {
        let ppp: [UInt8] = [0x00, 0x21] + Self.ipStack
        let pppoeHeader: [UInt8] = [
            0x11, 0x00, 0x00, 0x01,
            UInt8(ppp.count >> 8), UInt8(ppp.count & 0xFF),
        ]
        let bytes = Self.ethernet(type: 0x8864) + pppoeHeader + ppp
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | PPPoE | PPP | IPv4 | UDP | DNS")
        #expect(packet.layer(PPPoE.self)?.sessionID == 1)
        #expect(packet.layer(PPPoE.self)?.isSessionData == true)
        #expect(packet.layer(PPP.self)?.protocolNumber == 0x0021)
    }
}
