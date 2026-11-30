import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketTestSupport

/// `DecodeFailure` records which layer type's decoder failed, in both decode
/// drivers, without changing the failure's reason text.
@Suite("DecodeFailure layer attribution")
struct DecodeFailureAttributionTests {
    /// Ethernet / IPv4 (protocol TCP) / 5 bytes of a TCP header.
    static let truncatedTCP: Data = {
        var ip = ProtocolFixtures.ipv4Header
        ip[3] = 25  // total length: 20 + 5
        ip[9] = 6  // protocol: TCP
        return Data(ProtocolFixtures.ethernetHeader + ip + [0x04, 0xD2, 0x00, 0x50, 0x00])
    }()

    /// Ethernet / IPv4 / UDP to port 53 / 5 bytes of a DNS header (DNS has no
    /// fast-path slot in `StackDecoder`, so this exercises the registry path).
    static let truncatedDNS: Data = {
        var ip = ProtocolFixtures.ipv4Header
        ip[3] = 33  // total length: 20 + 8 + 5
        var udp = ProtocolFixtures.udpHeader
        udp[5] = 13  // UDP length: 8 + 5
        return Data(ProtocolFixtures.ethernetHeader + ip + udp + ProtocolFixtures.dnsQuery.prefix(5))
    }()

    @Test("Packet.decode names the failing layer", arguments: [
        (truncatedTCP, LayerType.tcp), (truncatedDNS, LayerType.dns),
    ])
    func packetDecode(_ bytes: Data, _ failing: LayerType) throws {
        let packet = Packet.decode(bytes, startingAt: .ethernet, using: .standard)
        let failure = try #require(packet.decodeFailure)
        #expect(failure.failedLayerType == failing)
        #expect(packet.failedLayerType == failing)
        let error = try #require(failure.decodingError)
        #expect(failure.reason == error.description)
    }

    @Test("StackDecoder names the failing layer", arguments: [
        (truncatedTCP, LayerType.tcp), (truncatedDNS, LayerType.dns),
    ])
    func stackDecoder(_ bytes: Data, _ failing: LayerType) throws {
        var stack = DecodedStack()
        StackDecoder().decode(bytes, startingAt: .ethernet, into: &stack)
        #expect(stack.failedLayerType == failing)
        #expect(stack.decodeFailure?.decodingError != nil)
        // Both drivers agree on the failure itself.
        let packet = Packet.decode(bytes, startingAt: .ethernet, using: .standard)
        #expect(stack.decodeFailure?.reason == packet.decodeFailure?.reason)
        #expect(stack.decodeFailure?.unconsumed == packet.decodeFailure?.unconsumed)
        stack.reset()
        #expect(stack.failedLayerType == nil)
    }

    @Test("lazy decoding names the failing layer")
    func lazy() throws {
        let captured = CapturedPacket(
            data: Self.truncatedTCP,
            info: CaptureInfo(timestampNanoseconds: 0, captureLength: 39, originalLength: 39),
            linkType: .ethernet)
        let failure = try #require(
            captured.lazyLayers(using: .standard).compactMap { $0 as? DecodeFailure }.first)
        #expect(failure.failedLayerType == .tcp)
    }

    @Test("a well-formed packet has no failed layer")
    func noFailure() {
        let bytes = Data(
            ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader
                + ProtocolFixtures.dnsQuery)
        #expect(Packet.decode(bytes, startingAt: .ethernet, using: .standard).failedLayerType == nil)
        var stack = DecodedStack()
        StackDecoder().decode(bytes, startingAt: .ethernet, into: &stack)
        #expect(stack.failedLayerType == nil)
    }

    @Test("a hand-built failure keeps its reason and optional layer")
    func handBuilt() {
        let plain = DecodeFailure(unconsumed: Data([1]), reason: "custom")
        #expect(plain.failedLayerType == nil)
        #expect(plain.decodingError == nil)
        #expect(plain.reason == "custom")
        let attributed = DecodeFailure(unconsumed: Data(), reason: "x", failedLayerType: .udp)
        #expect(attributed.failedLayerType == .udp)
    }
}
