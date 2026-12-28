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

    @Test("a payload over 65,535 bytes throws instead of wrapping; a jumbogram replays as captured")
    func oversizePayload() throws {
        let tcp = try serializeLayers(
            [TCP(sourcePort: 1, destinationPort: 2), Payload(Data(repeating: 0x5A, count: 70_000))],
            options: .init(fixLengths: true, computeChecksums: false))
        let jumboLength = UInt32(8 + tcp.count)
        let option = Data([6, 0, 0xC2, 4]) + withUnsafeBytes(of: jumboLength.bigEndian) { Data($0) }
        let asCaptured = SerializeOptions(fixLengths: false, computeChecksums: false)
        let wire = try serializeLayers(
            [
                IPv6(payloadLength: 0, nextHeader: .hopByHop, sourceAddress: .loopback, destinationAddress: .loopback),
                Payload(option + tcp),
            ], options: asCaptured)
        let packet = Packet.decode(wire, startingAt: .ipv6, using: .standard)
        #expect(packet.layer(TCP.self)?.payload.count == 70_000)
        #expect(try packet.serializedData(options: asCaptured) == wire)
        #expect(throws: SerializationError.valueTooLarge(.ipv6, field: "payload length")) {
            try packet.serializedData()
        }
    }

    @Test("bytes after \"no next header\" are kept as payload")
    func noNextHeader() throws {
        let trailing: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF]
        let addresses = [UInt8](repeating: 1, count: 32)
        let bare = Data([0x60, 0, 0, 0, 0, 4, 59, 64] + addresses + trailing)
        // Behind a Hop-by-Hop, Routing and Destination Options header in turn.
        let extended = [UInt8(0), 43, 60].map { header in
            let start: [UInt8] = [0x60, 0, 0, 0, 0, 12, header, 64]
            let noNext: [UInt8] = [59, 0, 0, 0, 0, 0, 0, 0]
            return Data(start + addresses + noNext + trailing)
        }
        for wire in [bare] + extended {
            let packet = Packet.decode(wire, startingAt: .ipv6, using: .standard)
            #expect(packet.payload?.bytes == Data(trailing))
            #expect(try packet.serializedData() == wire)
        }
    }
}
