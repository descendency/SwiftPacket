import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// Runs the differential corpus through the synchronous engines, on every
/// input path, and checks each against the golden recorded from the actor
/// API before the engines existed.
///
/// The non-explicit feeds pass no time on `process` at all: the packets carry
/// the step's time as capture metadata, so these runs also prove that packet
/// time is the default. `flush`/`close` keep their explicit times.
@Suite("Reassembly — engines and DecodedStack input against the golden")
struct ReassemblyEngineDifferentialTests {
    typealias C = ReassemblyCorpus

    enum Feed: CaseIterable {
        /// `Packet` from raw bytes (no metadata) with an explicit time.
        case packetExplicit
        /// `Packet` decoded from a `CapturedPacket`; time from the packet.
        case packetTimestamped
        /// `DecodedStack` from a `CapturedPacket`, `.owned`.
        case ownedStack
        /// `DecodedStack` from a `BorrowedPacketView` over one reused buffer
        /// (overwritten by every packet, like a capture ring), `.borrowed`.
        case borrowedStack
    }

    /// Hands each step's bytes to an engine in the chosen form.
    final class Feeder {
        let feed: Feed
        let ring = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: 1 << 17)
        var stack = DecodedStack()
        let decoder = StackDecoder()

        init(_ feed: Feed) { self.feed = feed }
        deinit { ring.deallocate() }

        func captured(_ bytes: Data, _ time: Date) -> CapturedPacket {
            CapturedPacket(
                data: bytes,
                info: CaptureInfo(timestamp: time, captureLength: bytes.count, originalLength: bytes.count),
                linkType: .raw)
        }

        func with<R>(
            _ bytes: Data, isIPv6: Bool, time: Date,
            packet: (Packet, Int64?) -> R, stack body: (DecodedStack, PacketBufferOwnership) -> R
        ) -> R {
            switch feed {
            case .packetExplicit:
                return packet(C.packet(from: bytes, isIPv6: isIPv6), CaptureInfo.nanoseconds(from: time))
            case .packetTimestamped:
                return packet(captured(bytes, time).decoded(using: .standard), nil)
            case .ownedStack:
                decoder.decode(captured(bytes, time), into: &stack)
                return body(stack, .owned)
            case .borrowedStack:
                // Scribble over the whole ring first, then copy the packet in.
                ring.initialize(repeating: 0xEE)
                _ = UnsafeMutableBufferPointer(rebasing: ring[0..<bytes.count]).initialize(from: bytes)
                let view = BorrowedPacketView(
                    buffer: UnsafeBufferPointer(rebasing: ring[0..<bytes.count]),
                    info: CaptureInfo(timestamp: time, captureLength: bytes.count, originalLength: bytes.count),
                    linkType: .raw)
                decoder.decode(view, into: &stack)
                let result = body(stack, .borrowed)
                stack.reset()
                return result
            }
        }
    }

    // MARK: Stream-style engines

    static func run<Event>(
        _ scenario: C.Scenario, feed: Feed,
        process: (Packet, Int64?, inout [Event]) -> Void,
        processStack: (DecodedStack, PacketBufferOwnership, inout [Event]) -> Void,
        flush: (Bool, Int64, inout [Event]) -> Void,
        close: (Int64, inout [Event]) -> Void,
        count: () -> Int,
        stream: (Event) -> TCPStreamKey,
        line: (Event, Bool) -> String
    ) -> [String] {
        let feeder = Feeder(feed)
        var out: [String] = []
        var events: [Event] = []
        for (index, step) in scenario.steps.enumerated() {
            events.removeAll()
            switch step {
            case let .packet(bytes, isIPv6, time):
                // Render inside the feed: borrowed deliveries are valid only there.
                let lines: [String] = feeder.with(
                    bytes, isIPv6: isIPv6, time: time,
                    packet: { packet, now in
                        process(packet, now, &events)
                        return events.map { line($0, true) }
                    },
                    stack: { stack, ownership in
                        processStack(stack, ownership, &events)
                        return events.map { line($0, true) }
                    })
                out.append("\(C.stepLabel(step, index)) s\(count())")
                out += lines
            case let .flush(force, time):
                flush(force, CaptureInfo.nanoseconds(from: time), &events)
                out.append("\(C.stepLabel(step, index)) s\(count())")
                out += C.canonical(events, stream: stream).map { line($0, false) }
            case let .close(time):
                close(CaptureInfo.nanoseconds(from: time), &events)
                out.append("\(C.stepLabel(step, index)) s\(count())")
                out += C.canonical(events, stream: stream).map { line($0, false) }
            }
        }
        return out
    }

    static func tcp(_ scenario: C.Scenario, _ feed: Feed) -> [String] {
        var engine = TCPReassembler.Engine(configuration: C.tcpConfiguration(scenario.variant))
        return run(
            scenario, feed: feed,
            process: { engine.process($0, nowNanoseconds: $1, into: &$2) },
            processStack: { engine.process($0, ownership: $1, into: &$2) },
            flush: { engine.flush(force: $0, nowNanoseconds: $1, into: &$2) },
            close: { engine.close(nowNanoseconds: $0, into: &$1) },
            count: { engine.streamCount }, stream: \.stream, line: { e, _ in C.line(e) })
    }

    static func connection(_ scenario: C.Scenario, _ feed: Feed) -> [String] {
        var engine = TCPConnectionAssembler.Engine(configuration: C.tcpConfiguration(scenario.variant))
        return run(
            scenario, feed: feed,
            process: { engine.process($0, nowNanoseconds: $1, into: &$2) },
            processStack: { engine.process($0, ownership: $1, into: &$2) },
            flush: { engine.flush(force: $0, nowNanoseconds: $1, into: &$2) },
            close: { engine.close(nowNanoseconds: $0, into: &$1) },
            count: { engine.streamCount }, stream: \.stream, line: { C.line($0, detailed: $1) })
    }

    static func http(_ scenario: C.Scenario, _ feed: Feed) -> [String] {
        var engine = HTTPStreamAssembler.Engine(
            configuration: .init(maximumBodyBytes: scenario.variant == 1 ? 100 : 1 << 20),
            reassemblerConfiguration: C.tcpConfiguration(0))
        return run(
            scenario, feed: feed,
            process: { engine.process($0, nowNanoseconds: $1, into: &$2) },
            processStack: { engine.process($0, ownership: $1, into: &$2) },
            flush: { engine.flush(force: $0, nowNanoseconds: $1, into: &$2) },
            close: { engine.close(nowNanoseconds: $0, into: &$1) },
            count: { engine.trackedStreamCount }, stream: \.stream, line: { e, _ in C.line(e) })
    }

    static func tls(_ scenario: C.Scenario, _ feed: Feed) -> [String] {
        var engine = TLSStreamAssembler.Engine(
            configuration: .init(maximumHandshakeBytes: scenario.variant == 1 ? 600 : 65_536),
            reassemblerConfiguration: C.tcpConfiguration(0))
        return run(
            scenario, feed: feed,
            process: { engine.process($0, nowNanoseconds: $1, into: &$2) },
            processStack: { engine.process($0, ownership: $1, into: &$2) },
            flush: { engine.flush(force: $0, nowNanoseconds: $1, into: &$2) },
            close: { engine.close(nowNanoseconds: $0, into: &$1) },
            count: { engine.trackedStreamCount }, stream: \.stream, line: { e, _ in C.line(e) })
    }

    static func ssh(_ scenario: C.Scenario, _ feed: Feed) -> [String] {
        var engine = SSHStreamAssembler.Engine(
            configuration: .init(maximumHandshakeBytes: scenario.variant == 1 ? 200 : 65_536),
            reassemblerConfiguration: C.tcpConfiguration(0))
        return run(
            scenario, feed: feed,
            process: { engine.process($0, nowNanoseconds: $1, into: &$2) },
            processStack: { engine.process($0, ownership: $1, into: &$2) },
            flush: { engine.flush(force: $0, nowNanoseconds: $1, into: &$2) },
            close: { engine.close(nowNanoseconds: $0, into: &$1) },
            count: { engine.trackedStreamCount }, stream: \.stream, line: { e, _ in C.line(e) })
    }

    // MARK: IP fragments

    /// Rebuilds the golden's two-column fragment line from one engine run:
    /// the `Packet`-path rendering and the `CapturedPacket`-path rendering of
    /// the same outcome.
    static func fragments(_ scenario: C.Scenario, _ feed: Feed) -> [String] {
        var engine = IPDefragmenter.Engine(configuration: C.fragmentConfiguration(scenario.variant))
        var capturedEngine = IPDefragmenter.Engine(configuration: C.fragmentConfiguration(scenario.variant))
        let feeder = Feeder(feed)
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            guard case let .packet(bytes, isIPv6, time) = step else { continue }
            let first: String = feeder.with(
                bytes, isIPv6: isIPv6, time: time,
                packet: { packet, now in
                    ReassemblyDifferentialTests.line(engine.process(packet, nowNanoseconds: now))
                },
                stack: { stack, ownership in
                    switch engine.process(stack, ownership: ownership) {
                    case .passThrough: return "pass \(C.digest(bytes))"
                    case .incomplete: return "inc"
                    case .reassembled(let captured):
                        let packet = Packet.decode(
                            captured.data, startingAt: isIPv6 ? .ipv6 : .ipv4, using: .standard)
                        return "re \(C.digest(captured.data)) \(packet.summary)"
                    }
                })
            let second = ReassemblyDifferentialTests.line(
                capturedEngine.process(feeder.captured(bytes, time)))
            out.append("p\(index) \(first) n\(engine.pendingCount) | \(second) n\(capturedEngine.pendingCount)")
        }
        return out
    }

    static func goldenLines(_ feed: Feed) -> [String] {
        var lines: [String] = []
        for scenario in C.tcpScenarios() {
            lines.append(C.goldenLine(scenario.name, tcp(scenario, feed)))
            lines.append(C.goldenLine("conn/" + scenario.name, connection(scenario, feed)))
        }
        for scenario in C.httpScenarios() { lines.append(C.goldenLine(scenario.name, http(scenario, feed))) }
        for scenario in C.tlsScenarios() { lines.append(C.goldenLine(scenario.name, tls(scenario, feed))) }
        for scenario in C.sshScenarios() { lines.append(C.goldenLine(scenario.name, ssh(scenario, feed))) }
        for scenario in C.fragmentScenarios() {
            lines.append(C.goldenLine(scenario.name, fragments(scenario, feed)))
        }
        return lines
    }

    @Test("every engine reproduces the golden on every input path", arguments: Feed.allCases)
    func enginesMatchGolden(_ feed: Feed) {
        ReassemblyDifferentialTests.compare(Self.goldenLines(feed), label: "\(feed)")
    }
}
