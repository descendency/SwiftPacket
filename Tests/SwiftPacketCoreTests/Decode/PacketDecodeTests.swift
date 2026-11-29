import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Packet.decode — full stacks and failure handling")
struct PacketDecodeTests {
    @Test("full Ethernet / IPv4 / UDP / DNS stack decodes end to end")
    func fullStack() {
        let bytes = Data(ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        let info = CaptureInfo(timestamp: .init(timeIntervalSince1970: 0), captureLength: bytes.count, originalLength: bytes.count)
        let captured = CapturedPacket(data: bytes, info: info, linkType: .ethernet)

        let packet = captured.decoded(using: .standard)
        #expect(packet.summary == "Ethernet | IPv4 | UDP | DNS")

        #expect(packet.layer(IPv4.self)?.sourceAddress.description == "192.0.2.1")
        #expect(packet.layer(UDP.self)?.destinationPort == 53)

        let dns = packet.layer(DNS.self)
        #expect(dns?.questions.first?.name == "example.com")
        #expect(dns?.questions.first?.type == 1)
        #expect(dns?.recursionDesired == true)

        // Semantic accessors resolve by category.
        #expect(packet.networkLayer is IPv4)
        #expect(packet.transportLayer is UDP)
    }

    @Test("a truncated frame yields a DecodeFailure rather than crashing")
    func truncatedFrame() {
        let info = CaptureInfo(timestamp: .init(timeIntervalSince1970: 0), captureLength: 3, originalLength: 3)
        let captured = CapturedPacket(data: Data([0xAA, 0xAA, 0xAA]), info: info, linkType: .ethernet)
        let packet = captured.decoded(using: .standard)
        #expect(packet.decodeFailure != nil)
    }

    @Test("a bogus IP version in a raw-IP capture fails gracefully")
    func bogusRawIP() {
        let info = CaptureInfo(timestamp: .init(timeIntervalSince1970: 0), captureLength: 4, originalLength: 4)
        let captured = CapturedPacket(data: Data([0x00, 0x00, 0x00, 0x00]), info: info, linkType: .raw)
        let packet = captured.decoded(using: .standard)
        #expect(packet.decodeFailure != nil)
    }
}
