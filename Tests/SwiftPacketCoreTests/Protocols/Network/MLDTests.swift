import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("MLD (ICMPv6 multicast listener discovery)")
struct MLDTests: ICMPv6Building {
    @Test("MLDv2 report decodes its multicast-address records")
    func mldv2Report() throws {
        var body: [UInt8] = [0x00, 0x00, 0x00, 0x01]  // reserved, 1 record
        body += [4, 0, 0x00, 0x01]  // record type 4 (change-to-exclude), 1 source
        body += [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]  // multicast ff02::1
        body += [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09]  // source

        let icmp = try Self.icmpv6(type: 143, body: body)
        let records = try #require(icmp.mldv2Records)
        #expect(records.count == 1)
        #expect(records[0].recordType == 4)
        #expect(records[0].multicastAddress.description == "ff02::1")
        #expect(records[0].sourceAddresses.first?.description == "2001:db8::9")
    }

    @Test("MLDv1 query and report decode the group address")
    func mldv1() throws {
        var body: [UInt8] = [0x27, 0x10, 0x00, 0x00]  // max resp delay 10000ms, reserved
        body += [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]  // ff02::1
        let query = try Self.icmpv6(type: 130, body: body)
        #expect(query.mldQuery?.multicastAddress.description == "ff02::1")
        #expect(query.mldQuery?.isVersion2 == false)

        let report = try Self.icmpv6(type: 131, body: body)
        #expect(report.mldv1MulticastAddress?.description == "ff02::1")
    }
}
