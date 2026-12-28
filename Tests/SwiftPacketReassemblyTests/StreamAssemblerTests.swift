import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// `StreamAssembler` reassembles TCP once for all its protocols. It must give
/// what the single-protocol assemblers, each with a TCP engine of its own,
/// give for the same calls.
@Suite("StreamAssembler")
struct StreamAssemblerTests {
    typealias C = ReassemblyCorpus

    /// Every stream scenario, some with their second half moved an hour back so
    /// the engines' clocks rewind and restamp what they hold.
    static func scenarios() -> [C.Scenario] {
        let all = C.tcpScenarios() + C.httpScenarios() + C.tlsScenarios() + C.sshScenarios()
        let rewound = all.enumerated().compactMap { index, scenario -> C.Scenario? in
            guard index % 3 == 0 else { return nil }
            let half = scenario.steps.count / 2
            let steps = scenario.steps.enumerated().map { index, step -> C.Step in
                guard index >= half else { return step }
                switch step {
                case let .packet(bytes, isIPv6, time): return .packet(bytes, isIPv6: isIPv6, time: time - 3600)
                case let .flush(force, time): return .flush(force: force, time: time - 3600)
                case let .close(time): return .close(time: time - 3600)
                }
            }
            return C.Scenario(name: "rewound/" + scenario.name, steps: steps, variant: scenario.variant)
        }
        return all + rewound
    }

    /// The three single-protocol engines, called together.
    struct Separate {
        var http: HTTPStreamAssembler.Engine
        var tls: TLSStreamAssembler.Engine
        var ssh: SSHStreamAssembler.Engine
    }

    @Test(
        "gives the same events as separate assemblers",
        arguments: ReassemblyEngineDifferentialTests.Feed.allCases)
    func matchesSeparateAssemblers(_ feed: ReassemblyEngineDifferentialTests.Feed) {
        var counts = [0, 0, 0]
        for (index, scenario) in Self.scenarios().enumerated() {
            let feeder = ReassemblyEngineDifferentialTests.Feeder(feed)
            // Every combination of a small buffer, a cap of three streams and
            // `.lastWins`, for every kind of scenario.
            let reassembly = C.tcpConfiguration(index % 8)
            let small = index % 2 == 1
            let http = HTTPStreamAssembler.Configuration(maximumBodyBytes: small ? 100 : 1 << 20)
            let tls = TLSStreamAssembler.Configuration(maximumHandshakeBytes: small ? 600 : 65_536)
            let ssh = SSHStreamAssembler.Configuration(maximumHandshakeBytes: small ? 200 : 65_536)
            var separate = Separate(
                http: .init(configuration: http, reassemblerConfiguration: reassembly),
                tls: .init(configuration: tls, reassemblerConfiguration: reassembly),
                ssh: .init(configuration: ssh, reassemblerConfiguration: reassembly))
            var tcp = TCPReassembler.Engine(configuration: reassembly)
            var combined = StreamAssembler.Engine(
                configuration: .init(http: http, tls: tls, ssh: ssh), reassemblerConfiguration: reassembly)

            for (number, step) in scenario.steps.enumerated() {
                var expected: [StreamEvent] = []
                var actual: [StreamEvent] = []
                switch step {
                case let .packet(bytes, isIPv6, time):
                    (expected, actual) = feeder.with(
                        bytes, isIPv6: isIPv6, time: time,
                        packet: { packet, now in
                            _ = tcp.process(packet, nowNanoseconds: now)
                            return (
                                separate.http.process(packet, nowNanoseconds: now).map(StreamEvent.http)
                                    + separate.tls.process(packet, nowNanoseconds: now).map(StreamEvent.tls)
                                    + separate.ssh.process(packet, nowNanoseconds: now).map(StreamEvent.ssh),
                                combined.process(packet, nowNanoseconds: now)
                            )
                        },
                        stack: { stack, ownership in
                            _ = tcp.process(stack, ownership: ownership)
                            return (
                                separate.http.process(stack, ownership: ownership).map(StreamEvent.http)
                                    + separate.tls.process(stack, ownership: ownership).map(StreamEvent.tls)
                                    + separate.ssh.process(stack, ownership: ownership).map(StreamEvent.ssh),
                                combined.process(stack, ownership: ownership)
                            )
                        })
                case let .flush(force, time):
                    let now = CaptureInfo.nanoseconds(from: time)
                    expected = separate.http.flush(force: force, nowNanoseconds: now).map(StreamEvent.http)
                    expected += separate.tls.flush(force: force, nowNanoseconds: now).map(StreamEvent.tls)
                    expected += separate.ssh.flush(force: force, nowNanoseconds: now).map(StreamEvent.ssh)
                    _ = tcp.flush(force: force, nowNanoseconds: now)
                    actual = combined.flush(force: force, nowNanoseconds: now)
                case let .close(time):
                    let now = CaptureInfo.nanoseconds(from: time)
                    expected = separate.http.close(nowNanoseconds: now).map(StreamEvent.http)
                    expected += separate.tls.close(nowNanoseconds: now).map(StreamEvent.tls)
                    expected += separate.ssh.close(nowNanoseconds: now).map(StreamEvent.ssh)
                    _ = tcp.close(nowNanoseconds: now)
                    actual = combined.close(nowNanoseconds: now)
                }
                for event in actual {
                    switch event {
                    case .http: counts[0] += 1
                    case .tls: counts[1] += 1
                    case .ssh: counts[2] += 1
                    }
                }
                let label = "\(scenario.name) \(C.stepLabel(step, number))"
                #expect(Self.lines(actual) == Self.lines(expected), "\(label)")
                // Fewer when a new connection reused the ports of an old one,
                // whose other direction the combined engine ends as well.
                #expect(combined.streamCount <= tcp.streamCount, "\(label)")
            }
        }
        // The corpus reaches all three protocols.
        #expect(counts.allSatisfy { $0 > 50 }, "\(counts)")
    }

    /// One line per event, in protocol order; across streams a flush has no
    /// defined order, so each protocol's are sorted by stream.
    static func lines(_ events: [StreamEvent]) -> [String] {
        var http: [HTTPStreamEvent] = []
        var tls: [TLSHandshakeEvent] = []
        var ssh: [SSHStreamEvent] = []
        for event in events {
            switch event {
            case let .http(event): http.append(event)
            case let .tls(event): tls.append(event)
            case let .ssh(event): ssh.append(event)
            }
        }
        var out = C.canonical(http, stream: \.stream).map { "http \(C.line($0))" }
        out += C.canonical(tls, stream: \.stream).map { "tls \(C.line($0))" }
        out += C.canonical(ssh, stream: \.stream).map { "ssh \(C.line($0))" }
        return out
    }

    static let request = Array("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)

    @Test("recovers only the configured protocols")
    func subset() {
        let packet = TCPFixtures.packet(seq: 1, flags: 0x18, payload: Self.request)
        var withHTTP = StreamAssembler.Engine(configuration: .init(tls: nil, ssh: nil))
        var withoutHTTP = StreamAssembler.Engine(configuration: .init(http: nil))
        #expect(withHTTP.process(packet).count == 1)
        #expect(withoutHTTP.process(packet).isEmpty)
        #expect(withoutHTTP.streamCount == 1)
    }

    @Test("appends to the caller's array and reports the stream")
    func sink() throws {
        var engine = StreamAssembler.Engine()
        var events: [StreamEvent] = []
        for index in 0..<3 as Range<UInt32> {
            engine.process(
                TCPFixtures.packet(
                    seq: 1 + index * UInt32(Self.request.count), flags: 0x18, payload: Self.request),
                into: &events)
        }
        #expect(events.count == 3)
        let event = try #require(events.first)
        guard case let .http(http) = event else {
            Issue.record("expected HTTP, got \(event)")
            return
        }
        #expect(event.stream == http.stream)
        #expect(event.connection == http.connection)
    }

    /// The first half of a message must not be joined to a second half that
    /// arrives after the stream went idle, even if the clock was set back in
    /// between: every protocol's state has to expire with the TCP stream.
    @Test("idle streams expire in every protocol", arguments: [false, true])
    func idle(rewinds: Bool) {
        let messages = [
            Self.request,
            TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody())),
            Array("SSH-2.0-OpenSSH_9.6\r\n".utf8),
        ]
        let second: Int64 = 1_000_000_000
        for (index, message) in messages.enumerated() {
            for idles in [false, true] {
                var engine = StreamAssembler.Engine(reassemblerConfiguration: .init(streamTimeout: 60))
                let half = message.count / 2
                var now = 1_000_000 * second
                var events = engine.process(
                    TCPFixtures.packet(seq: 1, flags: 0x18, payload: Array(message[..<half])), nowNanoseconds: now)
                #expect(events.isEmpty)
                if rewinds {
                    now -= 3600 * second
                    for _ in 0..<20 {
                        engine.process(
                            TCPFixtures.packet(seq: 1, flags: 0x10, reverse: true), nowNanoseconds: now, into: &events)
                    }
                }
                if idles { now += 120 * second }
                engine.flush(nowNanoseconds: now, into: &events)
                #expect(events.isEmpty)
                engine.process(
                    TCPFixtures.packet(seq: 1 + UInt32(half), flags: 0x18, payload: Array(message[half...])),
                    nowNanoseconds: now, into: &events)
                #expect(events.count == (idles ? 0 : 1), "message \(index), idles \(idles)")
            }
        }
    }

    /// A response to HEAD has no body. A HEAD request that was never answered
    /// must be forgotten in time, or it would cut a later response short.
    @Test("unanswered requests expire", arguments: [false, true])
    func unansweredRequests(rewinds: Bool) {
        let head = Array("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)
        let response = Array("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".utf8)
        let second: Int64 = 1_000_000_000
        for idles in [false, true] {
            var engine = StreamAssembler.Engine(reassemblerConfiguration: .init(streamTimeout: 60))
            var now = 1_000_000 * second
            #expect(engine.process(TCPFixtures.packet(seq: 1, flags: 0x18, payload: head), nowNanoseconds: now).count == 1)
            if rewinds {
                now -= 3600 * second
                for _ in 0..<20 {
                    _ = engine.process(TCPFixtures.packet(seq: 30, flags: 0x10), nowNanoseconds: now)
                }
            }
            if idles { now += 120 * second }
            #expect(engine.flush(nowNanoseconds: now).isEmpty)
            let events = engine.process(
                TCPFixtures.packet(seq: 1, flags: 0x18, payload: response, reverse: true), nowNanoseconds: now)
            guard case let .http(event)? = events.first else {
                Issue.record("no response")
                continue
            }
            #expect(event.body.count == (idles ? 5 : 0), "idles \(idles)")
        }
    }

    @Test("the actor forwards every call to its engine")
    func actor() async {
        let assembler = StreamAssembler()
        let response = Array("HTTP/1.1 200 OK\r\n\r\nbody".utf8)
        let first = await assembler.process(TCPFixtures.packet(seq: 1, flags: 0x18, payload: Self.request))
        #expect(first.count == 1)
        // Out of order until the flush skips the gap in front of it.
        let gap = await assembler.process(
            TCPFixtures.packet(seq: 5000, flags: 0x02, reverse: true), nowNanoseconds: 1)
        #expect(gap.isEmpty)
        let pending = await assembler.process(
            TCPFixtures.packet(seq: 5001, flags: 0x18, payload: response, reverse: true), nowNanoseconds: 1)
        #expect(pending.isEmpty)
        #expect(await assembler.streamCount == 2)
        #expect(await assembler.flush().isEmpty)
        // A body that runs until close completes at end of capture.
        #expect(await assembler.close().count == 1)
        #expect(await assembler.streamCount == 0)
    }
}
