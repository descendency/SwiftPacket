import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// Range-at-a-time reassembly held to the obvious byte-at-a-time rules.
@Suite("Reassembly against a byte model")
struct ReassemblyModelTests {
    @Test("lastWins delivers the newest copy of every byte")
    func lastWins() {
        for seed in 0..<200 as Range<UInt64> {
            var random = SplitMix64(seed: seed)
            // Sequence numbers wrap within the stream for some seeds.
            let start: UInt32 = seed % 2 == 0 ? 1_000 : UInt32.max - 100
            var engine = TCPReassembler.Engine(configuration: .init(overlapPolicy: .lastWins))
            var out: [TCPSegmentDelivery] = []
            engine.process(TCPFixtures.packet(seq: start &- 1, flags: 0x02), nowNanoseconds: 1, into: &out)

            // Everything after the first byte, in random overlapping pieces,
            // so nothing is delivered until the first byte fills the gap.
            var model = [UInt8?](repeating: nil, count: 260)
            for piece in 1...60 as ClosedRange<UInt8> {
                let offset = Int.random(in: 1..<200, using: &random)
                let count = Int.random(in: 1...60, using: &random)
                for index in offset..<(offset + count) { model[index] = piece }
                engine.process(
                    TCPFixtures.packet(
                        seq: start &+ UInt32(offset), flags: 0x10,
                        payload: [UInt8](repeating: piece, count: count)),
                    nowNanoseconds: 1, into: &out)
            }
            #expect(out.allSatisfy { $0.data.isEmpty })
            engine.process(TCPFixtures.packet(seq: start, flags: 0x10, payload: [0]), nowNanoseconds: 1, into: &out)
            model[0] = 0
            let contiguous = model.prefix { $0 != nil }.compactMap { $0 }
            #expect(out.flatMap { Array($0.data) } == contiguous, "seed \(seed)")
        }
    }

    @Test(
        "overlapping fragments resolve by policy",
        arguments: [IPDefragmenter.OverlapPolicy.firstWins, .lastWins, .bsd, .linux])
    func fragments(policy: IPDefragmenter.OverlapPolicy) {
        for seed in 0..<100 as Range<UInt64> {
            var random = SplitMix64(seed: seed)
            var pieces: [(offset: Int, bytes: [UInt8])] = []
            for index in 0..<12 as Range<UInt8> {
                let units = Int.random(in: 1...4, using: &random)
                pieces.append(
                    (Int.random(in: 0..<8, using: &random) * 8, [UInt8](repeating: index, count: units * 8)))
            }
            // The last fragment ends the datagram, and completes it only if
            // the others left no gap; whole coverage first makes sure of it.
            pieces.insert((0, [UInt8](repeating: 200, count: 96)), at: Int.random(in: 0...12, using: &random))
            pieces.append((96, [250, 251, 252]))

            // The piece that wins each byte, by the documented rules.
            func beats(_ a: Int, _ b: Int) -> Bool {
                switch policy {
                case .firstWins: return a < b
                case .lastWins: return a > b
                case .bsd: return (pieces[a].offset, a) < (pieces[b].offset, b)
                case .linux: return (pieces[a].offset, -a) < (pieces[b].offset, -b)
                }
            }
            let expected = (0..<99).map { position -> UInt8 in
                let holders = pieces.indices.filter {
                    (pieces[$0].offset..<(pieces[$0].offset + pieces[$0].bytes.count)).contains(position)
                }
                let winner = holders.min(by: beats)!
                return pieces[winner].bytes[position - pieces[winner].offset]
            }

            var engine = IPDefragmenter.Engine(configuration: .init(overlapPolicy: policy))
            var result: DefragmentationResult = .incomplete
            for (index, piece) in pieces.enumerated() {
                let fragment = FragmentBuilder.ipv4Fragment(
                    offset: piece.offset, more: index < pieces.count - 1, payload: piece.bytes)
                result = engine.process(
                    Packet.decode(fragment, startingAt: .ipv4, using: .standard), nowNanoseconds: 1)
            }
            #expect(result.packet.map { Array($0.data.dropFirst(20)) } == expected, "seed \(seed)")
        }
    }

    @Test("HTTP messages do not depend on how the stream is cut up", arguments: [1, 2, 3, 5, 64])
    func httpSegmentation(chunk: Int) {
        let text =
            "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "5\r\nhello\r\n0\r\nTrailer: \r\nOther: v\r\n\r\n"
            + "POST /b HTTP/1.1\nContent-Length: 3\n\nabc"
            + "POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            + "GET /d HTTP/1.1\r\n\r\n"
        var engine = HTTPStreamAssembler.Engine()
        var events: [HTTPStreamEvent] = []
        engine.process(TCPFixtures.packet(seq: 0, flags: 0x02), nowNanoseconds: 1, into: &events)
        for packet in TCPFixtures.segments(Array(text.utf8), chunk: chunk, start: 1) {
            engine.process(packet, nowNanoseconds: 1, into: &events)
        }
        let summary = events.map { event -> String in
            guard case .request(_, let target, _) = event.message.kind else { return "?" }
            return "\(target) \(String(decoding: event.body, as: UTF8.self))"
        }
        #expect(summary == ["/a hello", "/b abc", "/c ", "/d "])
    }
}
