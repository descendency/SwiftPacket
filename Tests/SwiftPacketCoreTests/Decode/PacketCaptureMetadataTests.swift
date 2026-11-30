import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketTestSupport

/// Capture metadata (timestamp, lengths, interface, link type) carried from a
/// `CapturedPacket` onto the decoded `Packet`, `LayerSequence`, and
/// `DecodedStack`.
@Suite("Capture metadata on decoded packets")
struct PacketCaptureMetadataTests {
    static let bytes = Data(
        ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader
            + ProtocolFixtures.dnsQuery)

    static let info = CaptureInfo(
        timestampNanoseconds: 1_700_000_000_123_456_789, captureLength: bytes.count,
        originalLength: bytes.count + 10, interfaceID: 3, comment: "hello", direction: .outbound)

    static let captured = CapturedPacket(data: bytes, info: info, linkType: .ethernet)

    @Test("decoded(using:) keeps capture info and link type")
    func decodedCarriesMetadata() throws {
        let packet = Self.captured.decoded(using: .standard)
        #expect(packet.captureInfo == Self.info)
        #expect(packet.linkType == .ethernet)
        #expect(packet.timestampNanoseconds == 1_700_000_000_123_456_789)
        #expect(packet.timestamp == Self.info.timestamp)
        #expect(packet.captureInfo?.interfaceID == 3)
        #expect(packet.captureInfo?.comment == "hello")
        // Same layers as a bare decode.
        let bare = Packet.decode(Self.bytes, startingAt: .ethernet, using: .standard)
        #expect(packet.summary == bare.summary)
        #expect(packet.layer(UDP.self)?.destinationPort == 53)
    }

    @Test("an unmapped link type still carries metadata")
    func unmappedLinkType() {
        let odd = LinkType(rawValue: 147)  // DLT_USER0: nothing registered
        let captured = CapturedPacket(data: Self.bytes, info: Self.info, linkType: odd)
        let packet = captured.decoded(using: .standard)
        #expect(packet.layers.count == 1)
        #expect(packet.payload != nil)
        #expect(packet.captureInfo == Self.info)
        #expect(packet.linkType == odd)
    }

    @Test("bare-byte decodes and hand-built packets have no metadata")
    func bareDecodeHasNoMetadata() {
        let bare = Packet.decode(Self.bytes, startingAt: .ethernet, using: .standard)
        #expect(bare.captureInfo == nil)
        #expect(bare.linkType == nil)
        #expect(bare.timestamp == nil)
        #expect(bare.timestampNanoseconds == nil)
        let built = Packet(data: Self.bytes, layers: bare.layers)
        #expect(built.captureInfo == nil)
        #expect(built.linkType == nil)
        #expect(CapturedPacket(built) == nil)
    }

    @Test("CapturedPacket(packet) recovers the original capture")
    func capturedFromPacket() throws {
        let packet = Self.captured.decoded(using: .standard)
        let recovered = try #require(CapturedPacket(packet))
        #expect(recovered == Self.captured)
    }

    @Test("serialization ignores capture metadata")
    func serializationIgnoresMetadata() throws {
        let withMetadata = Self.captured.decoded(using: .standard)
        let without = Packet.decode(Self.bytes, startingAt: .ethernet, using: .standard)
        #expect(try withMetadata.serializedData() == without.serializedData())
    }

    @Test("lazyLayers exposes the capture metadata")
    func lazyLayersMetadata() {
        let sequence = Self.captured.lazyLayers(using: .standard)
        #expect(sequence.captureInfo == Self.info)
        #expect(sequence.linkType == .ethernet)
        #expect(Array(sequence).count == 4)
    }

    @Test("StackDecoder with a CapturedPacket sets metadata; raw bytes and reset clear it")
    func stackDecoderMetadata() {
        let decoder = StackDecoder()
        var stack = DecodedStack()
        #expect(stack.captureInfo == nil)

        decoder.decode(Self.captured, into: &stack)
        #expect(stack.captureInfo == Self.info)
        #expect(stack.linkType == .ethernet)
        #expect(stack.timestampNanoseconds == 1_700_000_000_123_456_789)
        #expect(stack.timestamp == Self.info.timestamp)
        #expect(stack.udp?.destinationPort == 53)

        // Reusing the stack for raw bytes drops the previous packet's metadata.
        decoder.decode(Self.bytes, startingAt: .ethernet, into: &stack)
        #expect(stack.captureInfo == nil)
        #expect(stack.linkType == nil)
        #expect(stack.timestamp == nil)
        #expect(stack.udp?.destinationPort == 53)

        // A second captured packet replaces the first's metadata.
        decoder.decode(Self.captured, into: &stack)
        let other = CapturedPacket(
            data: Self.bytes,
            info: CaptureInfo(timestampNanoseconds: 5, captureLength: Self.bytes.count, originalLength: Self.bytes.count),
            linkType: .ethernet)
        decoder.decode(other, into: &stack)
        #expect(stack.timestampNanoseconds == 5)
        #expect(stack.captureInfo?.comment == nil)

        stack.reset()
        #expect(stack.captureInfo == nil)
        #expect(stack.linkType == nil)
        #expect(stack.layerTypes.isEmpty)

        // Unmapped link type: payload-only, metadata still set.
        let odd = LinkType(rawValue: 147)
        decoder.decode(CapturedPacket(data: Self.bytes, info: Self.info, linkType: odd), into: &stack)
        #expect(stack.payload != nil)
        #expect(stack.captureInfo == Self.info)
        #expect(stack.linkType == odd)
    }

    @Test("StackDecoder with a BorrowedPacketView sets metadata")
    func stackDecoderBorrowedView() {
        let decoder = StackDecoder()
        var stack = DecodedStack()
        let port: UInt16? = Self.bytes.withUnsafeBytes { raw in
            let view = BorrowedPacketView(
                buffer: raw.bindMemory(to: UInt8.self), info: Self.info, linkType: .ethernet)
            decoder.decode(view, into: &stack)
            let port = stack.udp?.destinationPort
            // Drop the slices that alias the borrowed buffer; metadata is owned.
            let info = stack.captureInfo
            stack.reset()
            #expect(info == Self.info)
            return port
        }
        #expect(port == 53)
    }
}
