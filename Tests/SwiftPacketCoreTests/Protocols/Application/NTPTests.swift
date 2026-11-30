import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("NTP")
struct NTPTests: RawIPv4Building {
    @Test("an NTP client request over UDP 123 decodes")
    func ntp() {
        var message: [UInt8] = [0x23, 0, 6, 0xEC]  // LI 0, v4, client; poll 6; prec -20
        message += Array(repeating: 0, count: 12)  // delay, dispersion, ref id
        message += Array(repeating: 0, count: 24)  // reference/origin/receive timestamps
        message += [0xEB, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00]  // transmit

        let length = 8 + message.count
        let udp: [UInt8] = [0xC0, 0x00, 0x00, 0x7B,  // 49152 -> 123
                            UInt8(length >> 8), UInt8(length & 0xFF), 0x00, 0x00]
        let packet = Packet.decode(
            Data(Self.ipv4(proto: 17, payloadLength: length) + udp + message),
            startingAt: .ipv4, using: .standard)

        #expect(packet.summary == "IPv4 | UDP | NTP")
        let layer = packet.layer(NTP.self)
        #expect(layer?.version == 4)
        #expect(layer?.modeName == "client")
        #expect(layer?.poll == 6)
        #expect(layer?.precision == -20)
        #expect(layer?.transmitDate != nil)
        // The fraction half-bit: .5 seconds.
        let interval = layer!.transmitTimestamp & 0xFFFF_FFFF
        #expect(interval == 0x8000_0000)
    }
}
