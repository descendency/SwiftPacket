import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IPsec AH")
struct AHTests: RawIPv4Building {
    @Test("AH authenticates in cleartext, so decoding continues through it")
    func ah() {
        // AH: next=UDP, payload length 4 (=> 24-byte header, 12-byte ICV).
        var ah: [UInt8] = [17, 4, 0x00, 0x00]
        ah += [0x00, 0x00, 0x20, 0x00]  // SPI
        ah += [0x00, 0x00, 0x00, 0x09]  // sequence
        ah += Array(repeating: 0xAB, count: 12)  // ICV
        let payload = ah + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery
        let packet = Self.decode(proto: 51, payload)

        #expect(packet.summary == "IPv4 | AH | UDP | DNS")
        let layer = packet.layer(AH.self)
        #expect(layer?.spi == 0x2000)
        #expect(layer?.sequenceNumber == 9)
        #expect(layer?.nextHeader == .udp)
        #expect(layer?.icv.count == 12)
        #expect(packet.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("an ICV too long for the length field does not trap the serializer")
    func oversizeICV() throws {
        let ah = AH(nextHeader: .tcp, spi: 1, sequenceNumber: 1, icv: Data(count: 1100))
        #expect(throws: SerializationError.valueTooLarge(.ah, field: "payload length")) {
            try serializeLayers([ah])
        }
    }
}
