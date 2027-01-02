import Foundation
import Testing

@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Link types and tags around IP")
struct LinkTypeTests: LinkFrameBuilding {
    /// What both decoders make of a packet with this link type.
    private func summary(_ bytes: [UInt8], _ link: LinkType) -> String {
        let info = CaptureInfo(
            timestamp: Date(timeIntervalSince1970: 0), captureLength: bytes.count, originalLength: bytes.count)
        let captured = CapturedPacket(data: Data(bytes), info: info, linkType: link)
        let packet = captured.decoded(using: .standard)
        var stack = DecodedStack()
        StackDecoder().decode(captured, into: &stack)
        #expect(stack.layerTypes == packet.layers.map(\.layerType))
        return packet.summary
    }

    @Test("IP without a link layer", arguments: [LinkType.raw, .ipv4])
    func bareIP(_ link: LinkType) {
        #expect(summary(Self.ipStack, link) == "IPv4 | UDP | DNS")
    }

    @Test("PPP frames with and without the HDLC bytes", arguments: [LinkType.ppp, .pppSerial])
    func ppp(_ link: LinkType) {
        #expect(summary([0xFF, 0x03, 0x00, 0x21] + Self.ipStack, link) == "PPP | IPv4 | UDP | DNS")
        #expect(summary([0x21] + Self.ipStack, link) == "PPP | IPv4 | UDP | DNS")
    }

    @Test("an FDDI frame chains through LLC and SNAP; one that manages the ring does not")
    func fddi() throws {
        let addresses = [UInt8](repeating: 2, count: 12)
        let snap: [UInt8] = [0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00]
        #expect(summary([0x50] + addresses + snap + Self.ipStack, .fddi) == "FDDI | LLC | IPv4 | UDP | DNS")
        #expect(summary([0x41] + addresses + [1, 2], .fddi) == "FDDI | Payload")
    }

    @Test("an NFLOG packet in both byte orders", arguments: [false, true])
    func nflog(bigEndian: Bool) throws {
        func attribute(_ type: UInt16, _ value: [UInt8]) -> [UInt8] {
            let head = [UInt16(value.count + 4), type].flatMap { number -> [UInt8] in
                let bytes = [UInt8(number >> 8), UInt8(number & 0xFF)]
                return bigEndian ? bytes : bytes.reversed()
            }
            return head + value + [UInt8](repeating: 0, count: (4 - value.count % 4) % 4)
        }
        let before = attribute(10, Array("DROP \0".utf8)) + attribute(4, [0, 0, 0, 7])
        let bytes = [2, 0, 0, 42] + before + attribute(9, Self.ipStack)
        #expect(summary(bytes, .nflog) == "NFLog | IPv4 | UDP | DNS")

        let result = try NFLogDecoder().decode(Data(bytes))
        let layer = try #require(result.layer as? NFLog)
        #expect(layer.group == 42)
        #expect(layer.prefix == "DROP ")
        #expect(layer.inputInterface == 7)
        #expect(layer.outputInterface == nil)
        #expect(layer.layerContents.count + layer.payload.count == 4 + before.count + 4 + Self.ipStack.count)
        // A length that does not cover its own header.
        #expect(throws: DecodingError.self) { try NFLogDecoder().decode(Data([2, 0, 0, 1, 0, 0, 0, 0, 0, 0])) }
    }

    @Test("a VN-Tag, alone and between VLAN tags")
    func vnTag() throws {
        let tag: [UInt8] = [0xC0, 0x05, 0x80, 0x09]
        let inner: [UInt8] = tag + [0x08, 0x00] + Self.ipStack
        #expect(Packet.decode(Data(Self.ethernet(type: 0x8926) + inner), startingAt: .ethernet, using: .standard).summary
            == "Ethernet | VNTag | IPv4 | UDP | DNS")
        let vlan: [UInt8] = tag + [0x81, 0x00, 0, 5, 0x08, 0x00] + Self.ipStack
        #expect(Packet.decode(Data(Self.ethernet(type: 0x8926) + vlan), startingAt: .ethernet, using: .standard).summary
            == "Ethernet | VNTag | 802.1Q | IPv4 | UDP | DNS")
        let layer = try #require(try VNTagDecoder().decode(Data(inner)).layer as? VNTag)
        #expect(layer.isFromSwitch && layer.isPointer && layer.isLooped)
        #expect(layer.destinationInterface == 5 && layer.sourceInterface == 9 && layer.version == 0)
        #expect(Array(layer.layerContents) == Array(inner.prefix(6)))
    }

    @Test("a backbone tag has an Ethernet frame inside, and nesting has an end")
    func pbb() throws {
        let tag: [UInt8] = [0xB0, 0x01, 0x02, 0x03]
        let frame = Self.ethernet(type: 0x88E7) + tag + Self.ethernet(type: 0x0800) + Self.ipStack
        #expect(Packet.decode(Data(frame), startingAt: .ethernet, using: .standard).summary
            == "Ethernet | PBB | Ethernet | IPv4 | UDP | DNS")
        let layer = try #require(try PBBDecoder().decode(Data(tag)).layer as? PBB)
        #expect(layer.priority == 5 && layer.isDropEligible && layer.serviceID == 0x010203)
        #expect(Array(layer.layerContents) == tag)

        let deep = (0..<1000).flatMap { _ in Self.ethernet(type: 0x88E7) + tag }
        #expect(Packet.decode(Data(deep), startingAt: .ethernet, using: .standard).layers.count <= 33)
    }

    @Test("QUIC on other ports needs plausible connection IDs")
    func quicAnywhere() {
        func type(_ bytes: [UInt8]) -> LayerType {
            DecoderRegistry.standard.layerType(forUDPSource: 50000, destination: 4433, payload: Data(bytes))
        }
        let ids: [UInt8] = [2, 1, 1, 2, 3, 3]
        #expect(type([0xC0, 0, 0, 0, 1] + ids + [0, 0]) == .quic)
        #expect(type([0xC0, 0x6B, 0x33, 0x43, 0xCF] + ids + [0, 0]) == .quic)
        #expect(type([0xC0, 0, 0, 0, 1, 21] + [UInt8](repeating: 0, count: 40)) == .payload)
        #expect(type([0xC0, 0, 0, 0, 1, 20, 0, 0]) == .payload)
        // A Version Negotiation packet has to name a version of QUIC.
        #expect(type([0x80, 0, 0, 0, 0] + ids + [0x1A, 0x2A, 0x3A, 0x4A, 0, 0, 0, 1]) == .quic)
        #expect(type([0x80, 0, 0, 0, 0] + ids + [0, 0, 0, 2]) == .payload)
        #expect(type([UInt8](repeating: 0x80, count: 4) + [UInt8](repeating: 0, count: 40)) == .payload)
    }
}
