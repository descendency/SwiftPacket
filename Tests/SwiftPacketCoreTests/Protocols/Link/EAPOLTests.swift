import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("EAPOL")
struct EAPOLTests: LinkFrameBuilding {
    @Test("an EAPOL start packet decodes")
    func eapol() {
        let bytes = Self.ethernet(type: 0x888E) + [0x02, 0x01, 0x00, 0x00]
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | EAPOL")
        #expect(packet.layer(EAPOL.self)?.typeName == "Start")
        #expect(packet.layer(EAPOL.self)?.version == 2)
    }
}
