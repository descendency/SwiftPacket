import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IPv6")
struct IPv6Tests {
    @Test("IPv6 header decodes and chains to UDP")
    func ipv6() throws {
        var bytes: [UInt8] = [0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 0x11, 0x40]
        bytes += [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]  // src
        bytes += [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]  // dst
        bytes += [0x00, 0x35, 0xC0, 0x00, 0x00, 0x08, 0x00, 0x00]  // UDP header

        let result = try IPv6Decoder().decode(Data(bytes))
        let ip = try #require(result.layer as? IPv6)
        #expect(ip.version == 6)
        #expect(ip.nextHeader == .udp)
        #expect(ip.hopLimit == 64)
        #expect(ip.sourceAddress.description == "2001:db8::1")
    }
}
