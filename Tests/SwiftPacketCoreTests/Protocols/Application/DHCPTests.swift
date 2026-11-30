import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("DHCPv4 and DHCPv6")
struct DHCPTests: RawIPv4Building {
    @Test("a DHCPv4 REQUEST over UDP 68→67 decodes fields and options")
    func dhcpv4() {
        let dhcp = Self.dhcpMessage()
        let length = 8 + dhcp.count
        let udp: [UInt8] = [0x00, 0x44, 0x00, 0x43,  // 68 -> 67
                            UInt8(length >> 8), UInt8(length & 0xFF), 0x00, 0x00]
        let packet = Packet.decode(
            Data(Self.ipv4(proto: 17, payloadLength: length) + udp + dhcp),
            startingAt: .ipv4, using: .standard)

        #expect(packet.summary == "IPv4 | UDP | DHCPv4")
        let layer = packet.layer(DHCPv4.self)
        #expect(layer?.messageTypeName == "REQUEST")
        #expect(layer?.transactionID == 0xDEAD_BEEF)
        #expect(layer?.broadcast == true)
        #expect(layer?.yourAddress.description == "192.0.2.50")
        #expect(layer?.clientMAC?.description == "aa:bb:cc:dd:ee:ff")
        #expect(layer?.hostname == "mac1")
        #expect(layer?.requestedAddress?.description == "192.0.2.50")
        #expect(layer?.leaseTime == 86400)
    }

    @Test("a DHCPv6 SOLICIT over UDP 546→547 decodes options")
    func dhcpv6() {
        var message: [UInt8] = [1, 0xAB, 0xCD, 0xEF]  // SOLICIT + transaction id
        message += [0x00, 0x01, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44]  // client id option
        message += [0x00, 0x08, 0x00, 0x02, 0x00, 0x00]  // elapsed time option

        let length = 8 + message.count
        let udp: [UInt8] = [0x02, 0x22, 0x02, 0x23,  // 546 -> 547
                            UInt8(length >> 8), UInt8(length & 0xFF), 0x00, 0x00]
        let packet = Packet.decode(
            Data(Self.ipv4(proto: 17, payloadLength: length) + udp + message),
            startingAt: .ipv4, using: .standard)

        #expect(packet.summary == "IPv4 | UDP | DHCPv6")
        let layer = packet.layer(DHCPv6.self)
        #expect(layer?.messageTypeName == "SOLICIT")
        #expect(layer?.transactionID == 0xABCDEF)
        #expect(layer?.options.count == 2)
        #expect(layer?.option(1) == Data([0x11, 0x22, 0x33, 0x44]))
    }
}
