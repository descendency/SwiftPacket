import Foundation
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport
import Testing

@Suite("Packet decode and stream handoff")
struct StreamDecodeTests {
    private let client = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody()))
    private let server = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 2, TLSFixtures.serverHelloBody()))
    private let cert = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 11, TLSFixtures.certificateBody()))

    private func capture(_ packet: Packet) -> CapturedPacket {
        CapturedPacket(
            data: packet.data,
            info: .init(timestampNanoseconds: 123, captureLength: packet.data.count, originalLength: packet.data.count),
            linkType: .raw)
    }

    @Test("Owned and borrowed direct captures match deferred and fully decoded inputs across the stream corpus")
    func corpus() {
        let feeder = ReassemblyEngineDifferentialTests.Feeder(.ownedStack)
        let deferred = DecoderRegistry.standard.selectingApplications(.excluding([.tls]))
        for scenario in StreamAssemblerTests.scenarios() {
            var full = StreamAssembler.Engine()
            var raw = StreamAssembler.Engine()
            var borrowed = StreamAssembler.Engine()
            var reference = StreamAssembler.Engine()
            for step in scenario.steps {
                let expected, a, b, c: [StreamEvent]
                switch step {
                case let .packet(bytes, _, time):
                    let frame = feeder.captured(bytes, time)
                    expected = reference.process(frame.decoded(using: deferred))
                    a = full.process(frame.decoded(using: .standard))
                    b = raw.process(frame)
                    c = frame.withBorrowedView { view in borrowed.process(view) }
                case let .flush(force, time):
                    let now = CaptureInfo.nanoseconds(from: time)
                    expected = reference.flush(force: force, nowNanoseconds: now)
                    a = full.flush(force: force, nowNanoseconds: now)
                    b = raw.flush(force: force, nowNanoseconds: now)
                    c = borrowed.flush(force: force, nowNanoseconds: now)
                case let .close(time):
                    let now = CaptureInfo.nanoseconds(from: time)
                    expected = reference.close(nowNanoseconds: now)
                    a = full.close(nowNanoseconds: now)
                    b = raw.close(nowNanoseconds: now)
                    c = borrowed.close(nowNanoseconds: now)
                }
                let lines = StreamAssemblerTests.lines(expected)
                for events in [a, b, c] {
                    #expect(StreamAssemblerTests.lines(events) == lines, "\(scenario.name)")
                }
            }
        }
    }

    @Test("A full packet reuses parsed arrays while a stale or truncated candidate cannot replace the TCP bytes")
    func reuse() throws {
        let packet = TCPFixtures.packet(seq: 1, flags: 0x18, payload: client)
        let hello = try #require(packet.layer(TLS.self)?.clientHello)
        var engine = TLSStreamAssembler.Engine()
        let result = try #require(engine.process(packet).first?.tls.clientHello)
        // The cipher list is built per parse. Compare while both buffers are alive.
        let shared = hello.cipherSuites.withUnsafeBufferPointer { a in
            result.cipherSuites.withUnsafeBufferPointer { b in a.baseAddress == b.baseAddress }
        }
        #expect(shared)
        var changed = client
        changed[11] ^= 1
        for bytes in [changed, Array(client.dropLast()), client + [22]] {
            let stale = try TLSDecoder.parse(Data(bytes))
            let inconsistent = Packet(data: packet.data, layers: Array(packet.layers.dropLast()) + [stale])
            var fresh = TLSStreamAssembler.Engine()
            let event = try #require(fresh.process(inconsistent).first)
            #expect(event.tls.clientHello?.random == hello.random)
            #expect(event.tls.layerContents == Data(client))
        }
        var capped = TLSStreamAssembler.Engine(configuration: .init(maximumHandshakeBytes: client.count - 1))
        #expect(capped.process(packet).isEmpty)
    }

    @Test("Borrowed memory may be poisoned immediately after a complete or split delivery")
    func poisoned() throws {
        for bytes in [client, server + cert] {
            for chunk in [bytes.count, 31] {
                var direct = StreamAssembler.Engine()
                var combined = StreamAssembler.Engine()
                var standalone = TLSStreamAssembler.Engine()
                var stack = DecodedStack()
                var observed: [TLSHandshakeEvent] = []
                for packet in TCPFixtures.segments(bytes, chunk: chunk, start: 17) {
                    let frame = capture(packet)
                    var buffer = Array(frame.data)
                    buffer.withUnsafeMutableBufferPointer { ring in
                        let view = BorrowedPacketView(buffer: UnsafeBufferPointer(ring), info: frame.info, linkType: .raw)
                        StackDecoder().decode(view, into: &stack)
                        observed += standalone.process(stack)
                        for event in combined.process(stack) + direct.process(view) {
                            if case let .tls(e) = event { observed.append(e) }
                        }
                        stack.reset()
                        ring.update(repeating: 0xEE)
                    }
                }
                let last = observed.filter { $0.discovery == (bytes == client ? .clientHello : .certificates) }
                #expect(last.count == 3)
                let expected = try TLSDecoder.parse(Data(bytes))
                for event in last {
                    let tls = event.tls
                    #expect(tls.layerContents == Data(bytes))
                    #expect(tls.records.map(\.fragment) == expected.records.map(\.fragment))
                    #expect(tls.clientHello?.random == expected.clientHello?.random)
                    #expect(tls.clientHello?.ja4 == expected.clientHello?.ja4)
                    #expect(tls.serverHello?.random == expected.serverHello?.random)
                    #expect(tls.certificateDERs == expected.certificateDERs)
                    #expect(tls.certificates.map(\.der) == expected.certificates.map(\.der))
                }
            }
        }
    }

    @Test("Direct actor input accepts an owned capture")
    func actor() async {
        let stream = StreamAssembler()
        let events = await stream.process(capture(TCPFixtures.packet(seq: 1, flags: 0x18, payload: client)))
        #expect(events.count == 1)
    }
}
