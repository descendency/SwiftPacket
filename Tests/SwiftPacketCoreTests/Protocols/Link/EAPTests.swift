import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("EAP")
struct EAPTests {
    @Test("EAP decodes an Identity response and routes from EAPOL")
    func eap() throws {
        // EAPOL (version 2, type 0 EAP-Packet) wrapping an EAP Response/Identity.
        let eap: [UInt8] = [2, 0, 0, 9, 1] + Array("bob".utf8)  // code 2, id 0, len 9, type 1
        let eapol: [UInt8] = [0x02, 0x00, 0x00, UInt8(eap.count)] + eap
        let frame = Array(ProtocolFixtures.ethernetHeader.dropLast(2)) + [0x88, 0x8E] + eapol
        let packet = Packet.decode(Data(frame), startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | EAPOL | EAP")
        let eapLayer = packet.layer(EAP.self)
        #expect(eapLayer?.codeName == "Response")
        #expect(eapLayer?.methodType == 1)
        #expect(eapLayer?.identity == "bob")
    }
}
