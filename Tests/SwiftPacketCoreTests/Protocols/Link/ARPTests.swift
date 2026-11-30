import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ARP")
struct ARPTests {
    @Test("ARP request decodes with typed sender/target accessors")
    func arp() throws {
        let bytes: [UInt8] = [
            0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0xC0, 0x00, 0x02, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x02, 0x02,
        ]
        let result = try ARPDecoder().decode(Data(bytes))
        let arp = try #require(result.layer as? ARP)
        #expect(arp.op == .request)
        #expect(arp.senderMAC?.description == "11:22:33:44:55:66")
        #expect(arp.senderIPv4?.description == "192.0.2.1")
        #expect(arp.targetIPv4?.description == "192.0.2.2")
    }
}
