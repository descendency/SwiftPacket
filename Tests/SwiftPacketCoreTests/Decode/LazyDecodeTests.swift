import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Lazy decoding")
struct LazyDecodeTests {

    // A reference counter used to observe whether a decoder actually ran.
    final class CallCounter: @unchecked Sendable {
        var count = 0
    }

    // Wraps the real DNS decoder, recording each invocation.
    struct SpyDNSDecoder: LayerDecoder {
        let counter: CallCounter
        func decode(_ data: Data) throws -> DecodeResult {
            counter.count += 1
            return try DNSDecoder().decode(data)
        }
    }

    static func goldenCapture() -> CapturedPacket {
        let bytes = Data(
            ProtocolFixtures.ethernetHeader
                + ProtocolFixtures.ipv4Header
                + ProtocolFixtures.udpHeader
                + ProtocolFixtures.dnsQuery
        )
        let info = CaptureInfo(
            timestamp: .init(timeIntervalSince1970: 0),
            captureLength: bytes.count,
            originalLength: bytes.count
        )
        return CapturedPacket(data: bytes, info: info, linkType: .ethernet)
    }

    private static func spyRegistry(_ counter: CallCounter) -> DecoderRegistry {
        var registry = DecoderRegistry()
        registry.register(.ethernet, decoder: EthernetDecoder())
        registry.register(.ipv4, decoder: IPv4Decoder())
        registry.register(.udp, decoder: UDPDecoder())
        registry.register(.dns, decoder: SpyDNSDecoder(counter: counter))
        registry.mapLink(.ethernet, to: .ethernet)
        return registry
    }

    @Test("lazy iteration produces the same layers as eager decoding")
    func lazyMatchesEager() {
        let captured = Self.goldenCapture()
        let eager = captured.decoded(using: .standard).layers.map { $0.layerType.name }
        let lazy = captured.lazyLayers(using: .standard).map { $0.layerType.name }

        #expect(lazy == eager)
        #expect(lazy == ["Ethernet", "IPv4", "UDP", "DNS"])
    }

    @Test("lazy and eager decoding agree on every packet and layer limit")
    func lazyMatchesEagerOnCorpus() {
        func describe(_ layers: [any Layer]) -> [String] {
            layers.map { "\($0.layerType.name) \(Array($0.layerContents)) \(Array($0.layerPayload)) \($0)" }
        }
        var failures = 0
        var truncated = 0
        // Without a TCP or DNS decoder, chains also end at an unknown type.
        var sparse = DecoderRegistry()
        sparse.register(.ethernet, decoder: EthernetDecoder())
        sparse.register(.ipv4, decoder: IPv4Decoder())
        sparse.register(.udp, decoder: UDPDecoder())
        sparse.mapLink(.ethernet, to: .ethernet)
        sparse.mapLink(.raw, to: .ipv4)
        for (index, item) in RoutingCorpus.items().enumerated() {
            let captured = CapturedPacket(
                data: item.data,
                info: CaptureInfo(
                    timestamp: Date(timeIntervalSince1970: 0), captureLength: item.data.count,
                    originalLength: item.data.count),
                linkType: item.link)
            let registry = index % 4 == 0 ? sparse : .standard
            let limit = index % 5 == 0 ? index % 4 : 32
            let first = registry.initialLayerType(for: item.link) ?? .payload
            let eager = Packet.decode(item.data, startingAt: first, using: registry, layerLimit: limit).layers
            let lazy = Array(captured.lazyLayers(using: registry, layerLimit: limit))
            #expect(describe(eager) == describe(lazy), "packet \(index)")
            if eager.last is DecodeFailure { failures += 1 }
            if eager.count == limit + 1 { truncated += 1 }
        }
        // The corpus reaches the endings that differ from a plain chain.
        #expect(failures > 50)
        #expect(truncated > 50)
    }

    @Test("a next layer without bytes ends the chain")
    func emptyRest() {
        struct Trailing: LayerDecoder {
            func decode(_ data: Data) throws -> DecodeResult {
                DecodeResult(layer: Payload(data), next: .next(.ipv4, Data()))
            }
        }
        let type = LayerType(identifier: "test.trailing", name: "Trailing", category: .metadata)
        var registry = DecoderRegistry.standard
        registry.register(type, decoder: Trailing())
        let packet = Packet.decode(Data([1, 2, 3]), startingAt: type, using: registry)
        #expect(packet.layers.map(\.layerType) == [.payload])
    }

    @Test("firstLayer stops before decoding deeper layers")
    func firstLayerStopsEarly() {
        let counter = CallCounter()
        let registry = Self.spyRegistry(counter)
        let captured = Self.goldenCapture()

        // Lazily finding UDP must not decode the DNS layer beneath it.
        let udp = captured.firstLayer(UDP.self, using: registry)
        #expect(udp?.destinationPort == 53)
        #expect(counter.count == 0)

        // A full eager decode reaches — and runs — the DNS decoder exactly once.
        _ = captured.decoded(using: registry)
        #expect(counter.count == 1)
    }

    @Test("firstLayer returns nil when the layer is absent")
    func firstLayerMissing() {
        let captured = Self.goldenCapture()
        // There is no TCP layer in this UDP packet.
        #expect(captured.firstLayer(TCP.self, using: .standard) == nil)
    }
}
