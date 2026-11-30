import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

// TCP flag bits (file scope so the instance test methods see them unqualified).
private let fin: UInt16 = 0x01
private let syn: UInt16 = 0x02
private let rst: UInt16 = 0x04
private let ack: UInt16 = 0x10

@Suite("TCP stream reassembly")
struct TCPReassemblyTests: TCPPacketBuilding, DocumentationAddresses {

    static func text(_ deliveries: [TCPSegmentDelivery]) -> String {
        deliveries.map { String(decoding: $0.data, as: UTF8.self) }.joined()
    }

    @Test("in-order segments deliver their bytes in sequence")
    func inOrder() async {
        let reassembler = TCPReassembler()
        var out: [TCPSegmentDelivery] = []
        out += await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        out += await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("hello ".utf8)))
        out += await reassembler.process(TCPFixtures.packet(seq: 1007, flags: ack, payload: Array("world".utf8)))
        #expect(Self.text(out) == "hello world")
        #expect(out.allSatisfy { !$0.hasGap })
    }

    @Test("out-of-order segments are buffered and reordered")
    func outOfOrder() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        // Deliver the second segment first: it must be held back.
        let held = await reassembler.process(TCPFixtures.packet(seq: 1007, flags: ack, payload: Array("world".utf8)))
        #expect(held.isEmpty)
        // Now the first segment arrives; both come out in order.
        let now = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("hello ".utf8)))
        #expect(Self.text(now) == "hello world")
    }

    @Test("a pure retransmit is discarded")
    func retransmit() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        _ = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("abc".utf8)))
        // Exact retransmit of the same bytes.
        let again = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("abc".utf8)))
        #expect(again.isEmpty)
    }

    @Test("an overlapping retransmit contributes only its fresh tail")
    func overlap() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        _ = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("abcde".utf8)))
        // Overlaps the last two bytes and adds "fg".
        let out = await reassembler.process(TCPFixtures.packet(seq: 1004, flags: ack, payload: Array("defg".utf8)))
        #expect(Self.text(out) == "fg")
    }

    @Test("mid-stream capture (no SYN) adopts the first segment's sequence")
    func midStream() async {
        let reassembler = TCPReassembler()
        let out = await reassembler.process(TCPFixtures.packet(seq: 5000, flags: ack, payload: Array("data".utf8)))
        #expect(Self.text(out) == "data")
    }

    @Test("FIN closes the stream after its data drains")
    func finTeardown() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        _ = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("bye".utf8)))
        let closing = await reassembler.process(TCPFixtures.packet(seq: 1004, flags: fin | ack))
        #expect(closing.contains { $0.isEnd })
        let count = await reassembler.streamCount
        #expect(count == 0)  // fully closed streams are dropped
    }

    @Test("RST tears the stream down immediately")
    func rstTeardown() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        let reset = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: rst))
        #expect(reset.contains { $0.isEnd })
    }

    @Test("forced flush skips an unrecoverable gap and reports its length")
    func gapSkip() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        _ = await reassembler.process(TCPFixtures.packet(seq: 1001, flags: ack, payload: Array("head".utf8)))
        // A segment 10 bytes past the hole (seq 1005..1015 missing 1005..1010).
        _ = await reassembler.process(TCPFixtures.packet(seq: 1015, flags: ack, payload: Array("tail".utf8)))

        let flushed = await reassembler.flush(force: true)
        #expect(Self.text(flushed) == "tail")
        #expect(flushed.first?.gapLength == 10)  // 1015 - 1005
        #expect(flushed.first?.hasGap == true)
    }

    @Test("both directions are tracked as independent streams")
    func bidirectional() async {
        let reassembler = TCPReassembler()
        let request = await reassembler.process(
            TCPFixtures.packet(seq: 100, flags: ack, payload: Array("GET /".utf8)))
        let response = await reassembler.process(
            TCPFixtures.packet(seq: 200, flags: ack, payload: Array("200 OK".utf8), reverse: true))
        #expect(Self.text(request) == "GET /")
        #expect(Self.text(response) == "200 OK")
        // The two directions share one canonical connection key.
        #expect(request.first?.stream.connection == response.first?.stream.connection)
        #expect(request.first?.stream != response.first?.stream)
        let count = await reassembler.streamCount
        #expect(count == 2)
    }

    @Test("sequence-number wraparound is handled")
    func wraparound() async {
        let reassembler = TCPReassembler()
        // Start just below the 32-bit boundary.
        let start: UInt32 = 0xFFFF_FFFE
        _ = await reassembler.process(TCPFixtures.packet(seq: start, flags: syn))
        var out: [TCPSegmentDelivery] = []
        // Data begins at start+1 (0xFFFFFFFF); "AB" spans the wrap to 0x0.
        out += await reassembler.process(TCPFixtures.packet(seq: start &+ 1, flags: ack, payload: Array("AB".utf8)))
        out += await reassembler.process(TCPFixtures.packet(seq: start &+ 3, flags: ack, payload: Array("CD".utf8)))
        #expect(Self.text(out) == "ABCD")
    }

    @Test("close() drains remaining buffered data past gaps")
    func closeDrains() async {
        let reassembler = TCPReassembler()
        _ = await reassembler.process(TCPFixtures.packet(seq: 1000, flags: syn))
        // Only an out-of-order segment sitting behind a gap.
        _ = await reassembler.process(TCPFixtures.packet(seq: 1010, flags: ack, payload: Array("late".utf8)))
        let drained = await reassembler.close()
        #expect(Self.text(drained) == "late")
        let count = await reassembler.streamCount
        #expect(count == 0)
    }

    @Test("random packets never trap the reassembler")
    func robustness() async {
        let reassembler = TCPReassembler()
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<500 {
            let seq = UInt32.random(in: .min ... .max, using: &generator)
            let flags = UInt16.random(in: 0...0x1F, using: &generator)
            let length = Int.random(in: 0...20, using: &generator)
            var payload = [UInt8](repeating: 0, count: length)
            for index in payload.indices { payload[index] = UInt8.random(in: .min ... .max, using: &generator) }
            _ = await reassembler.process(TCPFixtures.packet(seq: seq, flags: flags, payload: payload))
        }
        _ = await reassembler.close()
    }

    @Test("TCPReassembler enforces maximumBufferedBytes on ingest and frees streams on RST")
    func tcpReassemblerBoundsAndRST() async {
        let reassembler = TCPReassembler(configuration: .init(maximumBufferedBytes: 16))
        _ = await reassembler.process(TCPFixtures.packet(seq: 100, flags: 0x02))  // SYN
        // Send OOO segment exceeding 16 bytes -> must force gap-skip on ingest.
        let delivered = await reassembler.process(
            TCPFixtures.packet(seq: 110, flags: 0x10, payload: [UInt8](repeating: 0x41, count: 20)))
        #expect(delivered.first?.hasGap == true)
        #expect(delivered.first?.data.count == 20)

        // Buffer another OOO segment, then RST -> stream must be evicted immediately.
        _ = await reassembler.process(
            TCPFixtures.packet(seq: 200, flags: 0x10, payload: Array("ooo".utf8)))
        #expect(await reassembler.streamCount == 1)
        let rstOut = await reassembler.process(TCPFixtures.packet(seq: 130, flags: 0x04))
        #expect(rstOut.contains { $0.isEnd })
        #expect(await reassembler.streamCount == 0)
    }

    @Test("TCPReassembler OverlapPolicy distinguishes firstWins and lastWins on buffered OOO overlaps")
    func tcpReassemblerOverlapPolicy() async throws {
        let pSyn = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80, seq: 99, syn: true)
        // Out-of-order segment at seq 104: "AAAAAA" (104..<110)
        let pOOO1 = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80,
            seq: 104, ack: true, payload: Data("AAAAAA".utf8))
        // Overlapping OOO segment at seq 106: "BB" (106..<108)
        let pOOO2 = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80,
            seq: 106, ack: true, payload: Data("BB".utf8))
        // In-order segment at seq 100: "1234" (100..<104) releases everything
        let pInOrder = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80,
            seq: 100, ack: true, payload: Data("1234".utf8))

        func assemble(_ policy: TCPReassembler.OverlapPolicy) async -> String {
            let reassembler = TCPReassembler(configuration: .init(overlapPolicy: policy))
            var out = Data()
            for p in [pSyn, pOOO1, pOOO2, pInOrder] {
                for d in await reassembler.process(p) {
                    out.append(d.data)
                }
            }
            return String(data: out, encoding: .utf8) ?? ""
        }

        #expect(await assemble(.firstWins) == "1234AAAAAA")
        #expect(await assemble(.lastWins) == "1234AABBAA")
    }
}
