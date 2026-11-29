import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IGMP")
struct IGMPTests: RawIPv4Building {
    @Test("an IGMPv2 membership report decodes type and group")
    func igmpV2() {
        let igmp: [UInt8] = [0x16, 0x64, 0x00, 0x00, 224, 0, 0, 251]
        let packet = Self.decode(proto: 2, igmp)

        #expect(packet.summary == "IPv4 | IGMP")
        let layer = packet.layer(IGMP.self)
        #expect(layer?.typeName == "V2MembershipReport")
        #expect(layer?.groupAddress?.description == "224.0.0.251")
    }

    @Test("an IGMPv3 report decodes its group records")
    func igmpV3() {
        var igmp: [UInt8] = [0x22, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02]  // 2 records
        igmp += [2, 0, 0x00, 0x01, 239, 1, 2, 3, 10, 0, 0, 1]  // exclude, 1 source
        igmp += [1, 0, 0x00, 0x00, 239, 4, 5, 6]  // include, no sources
        let packet = Self.decode(proto: 2, igmp)

        let layer = packet.layer(IGMP.self)
        #expect(layer?.typeName == "V3MembershipReport")
        #expect(layer?.groupRecords.count == 2)
        #expect(layer?.groupRecords.first?.multicastAddress.description == "239.1.2.3")
        #expect(layer?.groupRecords.first?.sourceAddresses.first?.description == "10.0.0.1")
        #expect(layer?.groupRecords.last?.recordType == 1)
    }
}
