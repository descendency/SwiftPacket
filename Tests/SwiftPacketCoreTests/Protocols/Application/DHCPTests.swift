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

    /// A DHCPv4 reply up to and including the magic cookie.
    private static func dhcpReply(serverName: String = "", bootFile: String = "") -> Data {
        func field(_ hex: String, _ length: Int) -> Data {
            let bytes = hexBytes(hex)
            return bytes + Data(count: length - bytes.count)
        }
        var message = hexBytes("02010600 deadbeef 00000000") + Data(count: 16) + field("aabbccddeeff", 16)
        message += field(serverName, 64) + field(bootFile, 128)
        return message + hexBytes("63825363")
    }

    @Test("option overload adds the options in the file and sname fields", arguments: [
        (1, [53, 52, 12]), (2, [53, 52, 15]), (3, [53, 52, 12, 15]), (0, [53, 52]),
    ])
    func dhcpv4Overload(overload: Int, codes: [UInt8]) throws {
        let message = Self.dhcpReply(serverName: "0f026c6f ff", bootFile: "0c03626f78 ff")
            + hexBytes("350105 3401") + Data([UInt8(overload), 0xFF])
        let dhcp = try #require(try DHCPv4Decoder().decode(message).layer as? DHCPv4)
        #expect(dhcp.optionSequence == codes)
        #expect(dhcp.hostname == (overload & 1 == 1 ? "box" : nil))
    }

    @Test("parts of a split option are joined; a repeated fixed-length option is not")
    func dhcpv4SplitOption() throws {
        let message = Self.dhcpReply() + hexBytes("0c026162 3604c0000201 0c026364 3604c0000202 ff")
        let dhcp = try #require(try DHCPv4Decoder().decode(message).layer as? DHCPv4)
        #expect(dhcp.options.count == 4)
        #expect(dhcp.hostname == "abcd")
        #expect(dhcp.serverIdentifier == IPv4Address(192, 0, 2, 1))
    }

    @Test("options longer than 255 bytes are split when serialized", arguments: [0, 255, 256, 600])
    func dhcpv4LongOption(length: Int) throws {
        let value = Data((0..<length).map { UInt8($0 & 0xFF) })
        let crafted = DHCPv4(transactionID: 1, options: [DHCPOption(code: 121, value: value)])
        let decoded = try DHCPv4Decoder().decode(try serializeLayers([crafted])).layer as? DHCPv4
        #expect(decoded?.option(121) == value)
    }
}
