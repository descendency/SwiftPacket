import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IPsec ESP")
struct ESPTests: RawIPv4Building {
    @Test("ESP exposes SPI and sequence, keeping the rest opaque")
    func esp() {
        let esp: [UInt8] = [0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x05, 0xDE, 0xAD]
        let packet = Self.decode(proto: 50, esp)

        #expect(packet.summary == "IPv4 | ESP")
        let layer = packet.layer(ESP.self)
        #expect(layer?.spi == 0x1000)
        #expect(layer?.sequenceNumber == 5)
        #expect(layer?.encrypted.count == 2)
    }
}
