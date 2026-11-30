import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("CDP (Cisco Discovery Protocol)")
struct CDPTests {
    @Test("CDP decodes device ID, port, and platform TLVs")
    func cdp() throws {
        var body: [UInt8] = [0x02, 0xB4, 0x00, 0x00]  // version 2, ttl 180, checksum
        func tlv(_ type: UInt16, _ text: String) -> [UInt8] {
            let value = Array(text.utf8)
            let length = 4 + value.count
            return [UInt8(type >> 8), UInt8(type & 0xFF), UInt8(length >> 8), UInt8(length & 0xFF)] + value
        }
        body += tlv(1, "Switch1")  // Device ID
        body += tlv(3, "GigabitEthernet0/1")  // Port ID
        body += tlv(6, "cisco WS-C2960")  // Platform

        let result = try CDPDecoder().decode(Data(body))
        let cdp = try #require(result.layer as? CDP)
        #expect(cdp.version == 2)
        #expect(cdp.ttl == 180)
        #expect(cdp.deviceID == "Switch1")
        #expect(cdp.portID == "GigabitEthernet0/1")
        #expect(cdp.platform == "cisco WS-C2960")
    }

    @Test("CDP auto-routes from an LLC/SNAP frame with the Cisco OUI")
    func cdpRouting() throws {
        // 802.3 length-framed Ethernet → LLC/SNAP (OUI 00:00:0c, proto 0x2000).
        let snap: [UInt8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00]
        let cdpBody: [UInt8] = [0x02, 0xB4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x0B]
            + Array("Switch1".utf8)
        let frame = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
            + [UInt8(0), UInt8(snap.count + cdpBody.count)] + snap + cdpBody
        let packet = Packet.decode(Data(frame), startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | LLC | CDP")
        #expect(packet.layer(CDP.self)?.deviceID == "Switch1")
    }
}
