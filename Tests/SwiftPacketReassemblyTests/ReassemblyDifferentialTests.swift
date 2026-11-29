import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// Proves the reassemblers produce, call for call, the output they produced
/// before the synchronous-engine restructuring (Task 4).
///
/// Set `SWIFTPACKET_RECORD_REASSEMBLY_GOLDEN=/path/to/file` to write the
/// corpus's golden lines to that file instead of comparing. The checked-in
/// golden was recorded this way through the actor API at commit 117038d,
/// before any reassembly code changed, with an explicit time on every call.
@Suite("Reassembly — differential against pre-engine golden")
struct ReassemblyDifferentialTests {
    typealias C = ReassemblyCorpus

    // MARK: Actor transcripts (the API that existed before Task 4)

    static func tcpTranscript(_ scenario: C.Scenario) async -> [String] {
        let reassembler = TCPReassembler(configuration: C.tcpConfiguration(scenario.variant))
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            var deliveries: [TCPSegmentDelivery]
            switch step {
            case let .packet(bytes, isIPv6, time):
                deliveries = await reassembler.process(C.packet(from: bytes, isIPv6: isIPv6), now: time)
            case let .flush(force, time):
                deliveries = C.canonical(await reassembler.flush(force: force, now: time), stream: \.stream)
            case let .close(time):
                deliveries = C.canonical(await reassembler.close(now: time), stream: \.stream)
            }
            out.append("\(C.stepLabel(step, index)) s\(await reassembler.streamCount)")
            out += deliveries.map(C.line)
        }
        return out
    }

    static func connectionTranscript(_ scenario: C.Scenario) async -> [String] {
        let assembler = TCPConnectionAssembler(configuration: C.tcpConfiguration(scenario.variant))
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            switch step {
            case let .packet(bytes, isIPv6, time):
                let events = await assembler.process(C.packet(from: bytes, isIPv6: isIPv6), now: time)
                out.append("\(C.stepLabel(step, index)) s\(await assembler.streamCount)")
                out += events.map { C.line($0, detailed: true) }
            case let .flush(force, time):
                let events = C.canonical(await assembler.flush(force: force, now: time), stream: \.stream)
                out.append("\(C.stepLabel(step, index)) s\(await assembler.streamCount)")
                out += events.map { C.line($0, detailed: false) }
            case let .close(time):
                let events = C.canonical(await assembler.close(now: time), stream: \.stream)
                out.append("\(C.stepLabel(step, index)) s\(await assembler.streamCount)")
                out += events.map { C.line($0, detailed: false) }
            }
        }
        return out
    }

    static func httpTranscript(_ scenario: C.Scenario) async -> [String] {
        let assembler = HTTPStreamAssembler(
            configuration: .init(maximumBodyBytes: scenario.variant == 1 ? 100 : 1 << 20),
            reassemblerConfiguration: C.tcpConfiguration(0))
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            var events: [HTTPStreamEvent]
            switch step {
            case let .packet(bytes, isIPv6, time):
                events = await assembler.process(C.packet(from: bytes, isIPv6: isIPv6), now: time)
            case let .flush(force, time):
                events = C.canonical(await assembler.flush(force: force, now: time), stream: \.stream)
            case let .close(time):
                events = C.canonical(await assembler.close(now: time), stream: \.stream)
            }
            out.append("\(C.stepLabel(step, index)) s\(await assembler.trackedStreamCount)")
            out += events.map(C.line)
        }
        return out
    }

    static func tlsTranscript(_ scenario: C.Scenario) async -> [String] {
        let assembler = TLSStreamAssembler(
            configuration: .init(maximumHandshakeBytes: scenario.variant == 1 ? 600 : 65_536),
            reassemblerConfiguration: C.tcpConfiguration(0))
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            var events: [TLSHandshakeEvent]
            switch step {
            case let .packet(bytes, isIPv6, time):
                events = await assembler.process(C.packet(from: bytes, isIPv6: isIPv6), now: time)
            case let .flush(force, time):
                events = C.canonical(await assembler.flush(force: force, now: time), stream: \.stream)
            case let .close(time):
                events = C.canonical(await assembler.close(now: time), stream: \.stream)
            }
            out.append("\(C.stepLabel(step, index)) s\(await assembler.trackedStreamCount)")
            out += events.map(C.line)
        }
        return out
    }

    static func sshTranscript(_ scenario: C.Scenario) async -> [String] {
        let assembler = SSHStreamAssembler(
            configuration: .init(maximumHandshakeBytes: scenario.variant == 1 ? 200 : 65_536),
            reassemblerConfiguration: C.tcpConfiguration(0))
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            var events: [SSHStreamEvent]
            switch step {
            case let .packet(bytes, isIPv6, time):
                events = await assembler.process(C.packet(from: bytes, isIPv6: isIPv6), now: time)
            case let .flush(force, time):
                events = C.canonical(await assembler.flush(force: force, now: time), stream: \.stream)
            case let .close(time):
                events = C.canonical(await assembler.close(now: time), stream: \.stream)
            }
            out.append("\(C.stepLabel(step, index)) s\(await assembler.trackedStreamCount)")
            out += events.map(C.line)
        }
        return out
    }

    static func line(_ result: DefragmentationResult) -> String {
        switch result {
        case .passThrough(let packet): return "pass \(C.digest(packet.data))"
        case .incomplete: return "inc"
        case .reassembled(let packet): return "re \(C.digest(packet.data)) \(packet.summary)"
        }
    }

    static func line(_ result: CapturedReassemblyResult) -> String {
        switch result {
        case .passThrough(let captured): return "pass \(C.digest(captured.data))"
        case .incomplete: return "inc"
        case .reassembled(let captured):
            return "re \(C.digest(captured.data)) \(captured.linkType) \(captured.info.timestampNanoseconds)"
        }
    }

    /// Feeds both the `Packet` path (explicit `now:`) and the `CapturedPacket`
    /// path (time from the capture timestamp) of two defragmenters.
    static func fragmentTranscript(_ scenario: C.Scenario) async -> [String] {
        let configuration = C.fragmentConfiguration(scenario.variant)
        let byPacket = IPDefragmenter(configuration: configuration)
        let byCapture = IPDefragmenter(configuration: configuration)
        var out: [String] = []
        for (index, step) in scenario.steps.enumerated() {
            guard case let .packet(bytes, isIPv6, time) = step else { continue }
            let first = await byPacket.process(C.packet(from: bytes, isIPv6: isIPv6), now: time)
            let captured = CapturedPacket(
                data: bytes,
                info: CaptureInfo(timestamp: time, captureLength: bytes.count, originalLength: bytes.count),
                linkType: .raw)
            let second = await byCapture.process(captured)
            out.append(
                "p\(index) \(line(first)) n\(await byPacket.pendingCount) | \(line(second)) n\(await byCapture.pendingCount)")
        }
        return out
    }

    /// Every scenario's full transcript, keyed by golden-line name, in
    /// golden order.
    static func actorTranscripts() async -> [(name: String, transcript: [String])] {
        var all: [(name: String, transcript: [String])] = []
        for scenario in C.tcpScenarios() {
            all.append((scenario.name, await tcpTranscript(scenario)))
            all.append(("conn/" + scenario.name, await connectionTranscript(scenario)))
        }
        for scenario in C.httpScenarios() {
            all.append((scenario.name, await httpTranscript(scenario)))
        }
        for scenario in C.tlsScenarios() {
            all.append((scenario.name, await tlsTranscript(scenario)))
        }
        for scenario in C.sshScenarios() {
            all.append((scenario.name, await sshTranscript(scenario)))
        }
        for scenario in C.fragmentScenarios() {
            all.append((scenario.name, await fragmentTranscript(scenario)))
        }
        return all
    }

    /// Writes golden lines to `path` and full transcripts to `path.full`
    /// (for diffing two recordings when a scenario drifts).
    static func record(_ all: [(name: String, transcript: [String])], to path: String) throws {
        let lines = all.map { C.goldenLine($0.name, $0.transcript) }
        try (lines.joined(separator: "\n") + "\n").write(toFile: path, atomically: true, encoding: .utf8)
        let full = all.flatMap { ["== \($0.name)"] + $0.transcript }
        try (full.joined(separator: "\n") + "\n").write(toFile: path + ".full", atomically: true, encoding: .utf8)
    }

    static func compare(_ lines: [String], label: String) {
        let golden = ReassemblyGolden.text.split(separator: "\n").map(String.init)
        #expect(golden.count == lines.count, "\(label): golden has \(golden.count) lines, got \(lines.count)")
        var mismatches = 0
        for (actual, expected) in zip(lines, golden) where actual != expected {
            mismatches += 1
            if mismatches <= 20 { Issue.record("\(label): expected \(expected), got \(actual)") }
        }
        #expect(mismatches == 0, "\(label): \(mismatches) scenarios differ")
    }

    @Test("actor API reproduces the recorded golden for every scenario")
    func actorsMatchGolden() async throws {
        let all = await Self.actorTranscripts()
        if let path = ProcessInfo.processInfo.environment["SWIFTPACKET_RECORD_REASSEMBLY_GOLDEN"] {
            try Self.record(all, to: path)
            return
        }
        Self.compare(all.map { C.goldenLine($0.name, $0.transcript) }, label: "actors")
    }
}
