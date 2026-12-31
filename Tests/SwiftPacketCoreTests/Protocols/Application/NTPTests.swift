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

    private func decode(_ bytes: [UInt8]) throws -> NTP {
        try #require(try NTPDecoder().decode(Data(bytes)).layer as? NTP)
    }

    @Test("a control message is not read as a time message")
    func control() throws {
        // Read variables: a request, and a response with padding after its data.
        let request = try decode([0x16, 0x02, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])
        #expect(request.modeName == "control")
        #expect(request.version == 2)
        #expect(request.control?.opcode == 2)
        #expect(request.control?.isResponse == false)
        #expect(request.control?.data.isEmpty == true)

        let text = Array("stratum=2".utf8)
        let bytes: [UInt8] = [0x16, 0xE2, 0, 1, 0x06, 0x15, 0, 7, 0x01, 0xD4, 0, 9] + text + [0, 0, 0]
        let control = try #require(try decode(bytes).control)
        #expect(control.isResponse && control.isError && control.hasMore)
        #expect(control.sequence == 1 && control.status == 0x0615)
        #expect(control.associationID == 7 && control.offset == 468)
        #expect(control.data == Data(text))
        #expect(try decode(bytes).layerContents == Data(bytes))

        // A snapshot length can cut the data, but not the header.
        #expect(try decode(Array(bytes.prefix(14))).control?.data == Data(text.prefix(2)))
        #expect(throws: DecodingError.self) { try decode(Array(bytes.prefix(11))) }
    }

    @Test("a private message is not read as a time message")
    func privateMessage() throws {
        let request = try decode([0x17, 0x00, 0x03, 0x2A, 0, 0, 0, 0])
        #expect(request.modeName == "private")
        #expect(request.privateMessage?.requestCode == 42)
        #expect(request.privateMessage?.isResponse == false)

        let response = try decode([0xD7, 0x85, 0x03, 0x2A, 0x40, 0x06, 0, 72] + [UInt8](repeating: 1, count: 432))
        let message = try #require(response.privateMessage)
        #expect(message.isResponse && message.hasMore && message.isAuthenticated)
        #expect(message.sequence == 5 && message.implementation == 3 && message.errorCode == 4)
        #expect(message.itemCount == 6 && message.itemSize == 72 && message.data.count == 432)
        #expect(response.transmitTimestamp == 0 && response.control == nil)
        #expect(throws: DecodingError.self) { try decode([0x17, 0, 3, 42, 0, 0, 0]) }
    }
}
