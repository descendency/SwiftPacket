import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("NetFlow and IPFIX")
struct NetFlowTests {
    @Test("an IPFIX header is read with its own layout (RFC 7011 §3.1)")
    func ipfixHeader() throws {
        let message = hexBytes("000a 0010 5f000000 00000007 00000063")
        let flow = try #require(try NetFlowDecoder().decode(message).layer as? NetFlow)
        #expect(flow.version == 10)
        #expect(flow.messageLength == 16)
        #expect(flow.unixSeconds == 0x5F00_0000)
        #expect(flow.flowSequence == 7)
        #expect(flow.observationDomainID == 99)
        #expect(flow.count == 0)
        #expect(flow.sysUptimeMilliseconds == 0)
    }

    @Test("a NetFlow v9 header")
    func version9Header() throws {
        let message = hexBytes("0009 0002 00001000 5f000000 00000007 00000063")
        let flow = try #require(try NetFlowDecoder().decode(message).layer as? NetFlow)
        #expect(flow.count == 2)
        #expect(flow.sysUptimeMilliseconds == 0x1000)
        #expect(flow.unixSeconds == 0x5F00_0000)
        #expect(flow.flowSequence == 7)
        #expect(flow.messageLength == nil)
        #expect(flow.observationDomainID == nil)
    }
}
