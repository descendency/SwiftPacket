import Foundation
import Testing

import SwiftPacketCapture
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// Borrowed iteration with caller-local mutable state: a `DecodedStack` and a
/// `TCPReassembler.Engine` fed with `.borrowed` ownership, on every file
/// source, through the common async API and the file reader's synchronous one.
@Suite("Borrowed reads into a reassembly engine")
struct BorrowedReassemblyTests {
    static let message: [UInt8] = (0..<6_000).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) }

    /// The stream as Ethernet frames, with adjacent segments after the first
    /// (which fixes the stream's origin) swapped, so several arrive early and
    /// must be buffered (and therefore copied, since their bytes are borrowed).
    static func capture() throws -> URL {
        var segments = TCPFixtures.segments(message, chunk: 500, start: 1_000)
        for index in stride(from: 1, to: segments.count - 1, by: 2) {
            segments.swapAt(index, index + 1)
        }
        let ethernet = ProtocolFixtures.ethernetHeader
        let frames = segments.enumerated().map { index, packet in
            let data = Data(ethernet) + packet.data
            return CapturedPacket(
                data: data,
                info: CaptureInfo(
                    timestampNanoseconds: 1_000_000 * Int64(index + 1), captureLength: data.count,
                    originalLength: data.count),
                linkType: .ethernet)
        }
        let url = TestFiles.temporaryURL("pcap")
        try CaptureFileWriter.encode(packets: frames, linkType: .ethernet, format: .pcap).write(to: url)
        return url
    }

    /// What the loop carries: all of it is caller-owned and mutated in place.
    struct State: Sendable {
        var stack = DecodedStack()
        var engine = TCPReassembler.Engine()
        var deliveries: [TCPSegmentDelivery] = []
        var received = Data()
    }

    @Test("async borrowed batches on every source", arguments: ["PcapFileReader", "CaptureFileReader"])
    func asyncBorrowed(_ kind: String) async throws {
        let url = try Self.capture()
        defer { try? FileManager.default.removeItem(at: url) }
        let source: any PacketSource =
            kind == "PcapFileReader" ? try PcapFileReader(url: url) : try CaptureFileReader(contentsOf: url)
        let decoder = StackDecoder()

        var state = State()
        while try await source.forEachBorrowedPacket(maxCount: 4, state: &state, { view, state in
            decoder.decode(view, into: &state.stack)
            state.deliveries.removeAll(keepingCapacity: true)
            state.engine.process(state.stack, ownership: .borrowed, into: &state.deliveries)
            // Deliveries may alias the borrowed buffer: copy before returning.
            for delivery in state.deliveries { state.received.append(delivery.data) }
        }) > 0 {}
        #expect(Array(state.received) == Self.message)
        #expect(state.engine.streamCount == 1)
    }

    @Test("the file reader's synchronous borrowed read needs no state parameter")
    func synchronousBorrowed() throws {
        let url = try Self.capture()
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try CaptureFileReader(contentsOf: url)
        let decoder = StackDecoder()

        var stack = DecodedStack()
        var engine = TCPReassembler.Engine()
        var deliveries: [TCPSegmentDelivery] = []
        var received = Data()
        reader.forEachBorrowedPacket { view in
            decoder.decode(view, into: &stack)
            deliveries.removeAll(keepingCapacity: true)
            engine.process(stack, ownership: .borrowed, into: &deliveries)
            for delivery in deliveries { received.append(delivery.data) }
        }
        #expect(Array(received) == Self.message)
    }
}
