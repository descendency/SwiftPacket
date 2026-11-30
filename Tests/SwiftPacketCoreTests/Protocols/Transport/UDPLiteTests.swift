import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("UDP-Lite")
struct UDPLiteTests: RawIPv4Building {
    @Test("UDP-Lite decodes its checksum coverage")
    func udpLite() {
        let udpLite: [UInt8] = [0xC0, 0x00, 0x00, 0x50, 0x00, 0x08, 0x00, 0x00, 0x01, 0x02]
        let packet = Self.decode(proto: 136, udpLite)

        #expect(packet.summary == "IPv4 | UDPLite | Payload")
        let layer = packet.layer(UDPLite.self)
        #expect(layer?.checksumCoverage == 8)
        #expect(layer?.payload.count == 2)
    }
}
