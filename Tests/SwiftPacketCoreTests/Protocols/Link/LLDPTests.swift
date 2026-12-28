import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("LLDP")
struct LLDPTests: LinkFrameBuilding {
    @Test("LLDP TLVs decode chassis, port, TTL, and system name")
    func lldp() {
        var tlvs: [UInt8] = []
        tlvs += [0x02, 0x07, 4, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]  // chassis: MAC
        tlvs += [0x04, 0x06, 5] + Array("Gi0/1".utf8)  // port: interface name
        tlvs += [0x06, 0x02, 0x00, 0x78]  // ttl 120
        tlvs += [0x0A, 0x07] + Array("switch1".utf8)  // system name
        tlvs += [0x00, 0x00]  // end of LLDPDU

        let bytes = Self.ethernet(type: 0x88CC) + tlvs
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)

        #expect(packet.summary == "Ethernet | LLDP")
        let lldp = packet.layer(LLDP.self)
        #expect(lldp?.chassisID == "aa:bb:cc:dd:ee:ff")
        #expect(lldp?.portID == "Gi0/1")
        #expect(lldp?.ttl == 120)
        #expect(lldp?.systemName == "switch1")
        #expect(lldp?.tlvs.count == 4)
    }

    @Test("a six-character port component as chassis ID is text, not a MAC address")
    func portComponentChassisID() {
        let chassis = Data([0x02, 0x07, 0x03] + Array("Gi1/01".utf8))
        let port = Data([0x04, 0x07, 0x04] + Array("Gi1/02".utf8))
        let rest = Data([0x06, 0x02, 0, 120, 0, 0])
        let packet = Packet.decode(chassis + port + rest, startingAt: .lldp, using: .standard)
        let lldp = packet.layer(LLDP.self)
        #expect(lldp?.chassisID == "Gi1/01")
        #expect(lldp?.portID == "Gi1/02")
    }
}
