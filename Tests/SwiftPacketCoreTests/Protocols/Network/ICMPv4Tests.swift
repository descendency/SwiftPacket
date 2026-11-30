import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ICMPv4")
struct ICMPv4Tests {
    @Test("ICMPv4 echo request")
    func icmpv4() throws {
        let bytes: [UInt8] = [0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x70, 0x69]
        let result = try ICMPv4Decoder().decode(Data(bytes))
        let icmp = try #require(result.layer as? ICMPv4)
        #expect(icmp.type == 8)
        #expect(icmp.isEchoRequest)
    }
}
