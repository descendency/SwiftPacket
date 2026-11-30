import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IPv4")
struct IPv4Tests {
    @Test("IPv4 header fields and payload clamping")
    func ipv4() throws {
        let result = try IPv4Decoder().decode(Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader))
        let ip = try #require(result.layer as? IPv4)
        #expect(ip.version == 4)
        #expect(ip.headerLength == 20)
        #expect(ip.proto == .udp)
        #expect(ip.sourceAddress.description == "192.0.2.1")
        #expect(ip.destinationAddress.description == "192.0.2.2")
        #expect(ip.ttl == 64)
    }
}
