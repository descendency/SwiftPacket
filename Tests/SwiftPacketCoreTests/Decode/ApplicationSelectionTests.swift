import Foundation
import SwiftPacketTestSupport
import Testing
@testable import SwiftPacketCore

@Suite("Selective application decoding")
struct ApplicationSelectionTests {
    typealias Policy = DecoderRegistry.ApplicationDecoding

    private var dns: CapturedPacket {
        let bytes = Data(ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header
            + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        return CapturedPacket(
            data: bytes, info: .init(timestampNanoseconds: 1234, captureLength: bytes.count,
                originalLength: bytes.count, comment: "sample"), linkType: .ethernet)
    }

    @Test("All decode drivers agree, reuse clears stale slots and metadata survives")
    func drivers() throws {
        let frame = dns
        let full = frame.decoded(using: .standard)
        var stack = DecodedStack()
        let cases: [(Policy, Bool)] = [
            (.all, true), (.none, false), (.only([.dns]), true), (.only([]), false),
            (.excluding([.tls, .quic]), true), (.excluding([.dns]), false), (.all, true),
        ]
        for (selection, enabled) in cases {
            let registry = DecoderRegistry.standard.selectingApplications(selection)
            let packet = frame.decoded(using: registry)
            let decoder = StackDecoder(registry: registry)
            decoder.decode(frame, into: &stack)
            let expected: [LayerType] = [.ethernet, .ipv4, .udp, enabled ? .dns : .payload]
            #expect(packet.layers.map(\.layerType) == expected)
            #expect(frame.lazyLayers(using: registry).map(\.layerType) == expected)
            #expect(stack.layerTypes == expected)
            #expect(stack.captureInfo == frame.info)
            #expect(stack.connectionKey == full.connectionKey)
            #expect((stack.layer(DNS.self) != nil) == enabled)
            #expect(stack.udp?.payload == Data(ProtocolFixtures.dnsQuery))
            #expect(stack.payload?.bytes == (enabled ? nil : stack.udp?.payload))
            #expect(stack.decodeFailure == nil)
            frame.withBorrowedView { view in
                decoder.decode(view, into: &stack)
                #expect(stack.layerTypes == expected)
                #expect(stack.connectionKey == full.connectionKey)
                stack.reset()
            }
        }
    }

    @Test("Disabled decoders never run, including custom registrations and explicit first layers")
    func custom() {
        struct Trap: LayerDecoder {
            func decode(_ data: Data) throws -> DecodeResult {
                throw SwiftPacketCore.DecodingError.malformed("custom")
            }
        }
        let custom = LayerType(identifier: "test.application", name: "App", category: .application)
        var registry = DecoderRegistry.standard
        registry.route(udpPort: 53, to: custom)
        registry.register(custom, decoder: Trap())
        let disabled = registry.selectingApplications(.only([.dns]))
        #expect(dns.decoded(using: registry).layer(DecodeFailure.self) != nil)
        #expect(dns.decoded(using: disabled).layer(Payload.self)?.bytes == Data(ProtocolFixtures.dnsQuery))
        #expect(disabled.selectingApplications(.all).decoder(for: custom) != nil)
        var stack = DecodedStack()
        let raw = Data([1, 2, 3])
        for type in [custom, .dns, .quic, .tls, .dtls] {
            let off = registry.selectingApplications(.none)
            StackDecoder(registry: off).decode(raw, startingAt: type, into: &stack)
            #expect(stack.layerTypes == [.payload])
            #expect(stack.payload?.bytes == raw)
            #expect(Packet.decode(raw, startingAt: type, using: off).layer(Payload.self)?.bytes == raw)
        }
    }

    @Test("Shared UDP port selects QUIC and DTLS independently")
    func securitySniffers() {
        let samples: [(LayerType, [UInt8])] = [
            (.quic, [0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0]),
            (.dtls, [23, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 42]),
        ]
        var stack = DecodedStack()
        for (type, payload) in samples {
            let bytes = Data([0, 1, 1, 187, 0, UInt8(8 + payload.count), 0, 0] + payload)
            for allowed in [LayerType.quic, .dtls, .dns] {
                let registry = DecoderRegistry.standard.selectingApplications(.only([allowed]))
                StackDecoder(registry: registry).decode(bytes, startingAt: .udp, into: &stack)
                #expect(stack.layerTypes == [.udp, type == allowed ? type : .payload])
                if type != allowed { #expect(stack.payload?.bytes == Data(payload)) }
            }
        }
    }

    @Test("Selection preserves tunnel routing and decoding limits")
    func tunnel() {
        let registry = DecoderRegistry.standard.selectingApplications(.none)
        let length = UInt16(16 + dns.data.count)
        let bytes = Data([0, 1, 18, 181] + TLSFixtures.u16(length) + [0, 0, 8, 0, 0, 0, 0, 0, 1, 0]) + dns.data
        var stack = DecodedStack()
        for limit in 0...8 {
            StackDecoder(registry: registry, layerLimit: limit).decode(bytes, startingAt: .udp, into: &stack)
            let packet = Packet.decode(bytes, startingAt: .udp, using: registry, layerLimit: limit)
            #expect(stack.layerTypes == packet.layers.map(\.layerType))
        }
        #expect(stack.layerTypes == [.udp, .vxlan, .ethernet, .ipv4, .udp, .payload])
        #expect(stack.payload?.bytes == Data(ProtocolFixtures.dnsQuery))
    }
}
