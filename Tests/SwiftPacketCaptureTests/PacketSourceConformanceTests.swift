import Foundation
import Testing

import SwiftPacketCapture
@testable import SwiftPacketCore
import SwiftPacketTestSupport

// Generic helpers written only against `PacketSource` and its refinements,
// run against every source available on macOS. They prove that the three
// read paths (`packets()`, `packetBatches`, borrowed iteration) deliver the
// same packets, and that end of source, cancellation, sharing the cursor, and
// `close()` behave identically everywhere.

/// Everything `packets()` yields.
func readAll(_ source: any PacketSource) async throws -> [CapturedPacket] {
    var packets: [CapturedPacket] = []
    for try await packet in source.packets() { packets.append(packet) }
    return packets
}

/// Everything `packetBatches(maxCount:)` yields, checking every batch is
/// non-empty and within the limit.
func readAllBatched(_ source: any PacketSource, maxCount: Int) async throws -> [CapturedPacket] {
    var packets: [CapturedPacket] = []
    for try await batch in source.packetBatches(maxCount: maxCount) {
        #expect(!batch.isEmpty)
        #expect(batch.count <= maxCount)
        packets += batch
    }
    return packets
}

/// Everything borrowed iteration lends, copied out through the caller-local
/// state (an array that lives in the caller's frame, not behind a lock).
func readAllBorrowed(_ source: any PacketSource, maxCount: Int) async throws -> [CapturedPacket] {
    var packets: [CapturedPacket] = []
    while true {
        let lent = try await source.forEachBorrowedPacket(maxCount: maxCount, state: &packets) {
            view, packets in
            packets.append(view.toCapturedPacket())
        }
        #expect(lent <= maxCount)
        if lent == 0 { break }
    }
    return packets
}

/// The parts of a packet every source must agree on (pcapng-only metadata
/// such as the interface id is reported by `CaptureFileReader` only).
struct PacketKey: Equatable, CustomStringConvertible {
    let bytes: [UInt8]
    let nanoseconds: Int64
    let originalLength: Int

    init(_ packet: CapturedPacket) {
        bytes = Array(packet.data)
        nanoseconds = packet.info.timestampNanoseconds
        originalLength = packet.info.originalLength
    }

    var description: String { "#\(bytes.first ?? 0)@\(nanoseconds)" }
}

func keys(_ packets: [CapturedPacket]) -> [PacketKey] { packets.map(PacketKey.init) }

/// One kind of source over a fixture file, opened fresh for every use.
struct SourceFactory: Sendable, CustomTestStringConvertible {
    let name: String
    let format: CaptureFileFormat
    let open: @Sendable (URL) throws -> any PacketSource

    var testDescription: String { name }

    static let all: [SourceFactory] = [
        SourceFactory(name: "PcapFileReader pcap", format: .pcap) { try PcapFileReader(url: $0) },
        SourceFactory(name: "PcapFileReader pcapng", format: .pcapng) { try PcapFileReader(url: $0) },
        SourceFactory(name: "CaptureFileReader pcap", format: .pcap) { try CaptureFileReader(contentsOf: $0) },
        SourceFactory(name: "CaptureFileReader pcap no-copy", format: .pcap) {
            try CaptureFileReader(contentsOf: $0, copiesPacketData: false)
        },
        SourceFactory(name: "CaptureFileReader pcapng", format: .pcapng) {
            try CaptureFileReader(contentsOf: $0)
        },
    ]
}

/// Fixture capture: more than two read-ahead batches; packet `i` carries `i`
/// in its first two bytes and a distinct nanosecond timestamp.
enum SourceFixture {
    static let count = PacketSequence.AsyncIterator.readAhead * 2 + 11

    static let packets: [CapturedPacket] = (0..<count).map { index in
        let data = Data(
            [UInt8(truncatingIfNeeded: index), UInt8(truncatingIfNeeded: index >> 8)]
                + [UInt8](repeating: 0xAB, count: index % 40))
        return CapturedPacket(
            data: data,
            info: CaptureInfo(
                timestampNanoseconds: 1_700_000_000_000_000_000 + Int64(index) * 1_001,
                captureLength: data.count, originalLength: data.count + index % 3),
            linkType: .ethernet)
    }

    static func write(_ format: CaptureFileFormat) throws -> URL {
        let url = TestFiles.temporaryURL(format == .pcap ? "pcap" : "pcapng")
        try CaptureFileWriter.encode(
            packets: packets, linkType: .ethernet, format: format, timestampPrecision: .nanosecond
        ).write(to: url)
        return url
    }
}

@Suite("PacketSource conformance (every source)")
struct PacketSourceConformanceTests {
    static let expected = keys(SourceFixture.packets)

    @Test("packets(), packetBatches, and borrowed iteration yield identical packets", arguments: SourceFactory.all)
    func threePathsAgree(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }

        let sequential = try await readAll(factory.open(url))
        #expect(keys(sequential) == Self.expected)
        for maxCount in [1, 7, 64, 1000] {
            let batched = try await readAllBatched(factory.open(url), maxCount: maxCount)
            #expect(batched == sequential, "batches of \(maxCount)")
            let borrowed = try await readAllBorrowed(factory.open(url), maxCount: maxCount)
            #expect(borrowed == sequential, "borrowed batches of \(maxCount)")
        }
        #expect(try await readAllBatched(factory.open(url).packetBatches(), into: []) == sequential)
    }

    @Test("end of source stays ended on every read path", arguments: SourceFactory.all)
    func endOfSource(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)

        #expect(try await readAll(source).count == SourceFixture.count)
        var iterator = source.packets().makeAsyncIterator()
        #expect(try await iterator.next() == nil)
        #expect(try await iterator.next() == nil)
        var batches = source.packetBatches(maxCount: 8).makeAsyncIterator()
        #expect(try await batches.next() == nil)
        var unit: Void = ()
        let lent = try await source.forEachBorrowedPacket(maxCount: 8, state: &unit) { _, _ in }
        #expect(lent == 0)
    }

    @Test("all read paths share one cursor; packets() twice does not restart", arguments: SourceFactory.all)
    func sharedCursor(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)

        // Five borrowed packets, then the rest through two sequences.
        var first: [CapturedPacket] = []
        let lent = try await source.forEachBorrowedPacket(maxCount: 5, state: &first) {
            $1.append($0.toCapturedPacket())
        }
        #expect(lent == 5)
        var one = source.packets().makeAsyncIterator()
        let sixth = try #require(try await one.next())  // reads ahead a batch
        let rest = try await readAll(source)  // a second packets(): what is left after that batch
        var tail: [CapturedPacket] = []
        while let packet = try await one.next() { tail.append(packet) }

        // Every packet exactly once, in order within each reader.
        #expect(keys(first + [sixth] + tail + rest) == Self.expected)
        #expect(!rest.isEmpty)
    }

    @Test("cancellation ends the source, discards read-ahead, and stays ended", arguments: SourceFactory.all)
    func cancellation(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)

        let observed = await Task { () -> (Int, Bool, Bool, Int) in
            var iterator = source.packets().makeAsyncIterator()
            var read = 0
            while read < 10, (try? await iterator.next()) != nil { read += 1 }
            withUnsafeCurrentTask { $0?.cancel() }
            // Buffered packets are discarded; the engine reports the end.
            let afterCancel = (try? await iterator.next()) == nil
            var batches = source.packetBatches(maxCount: 4).makeAsyncIterator()
            let batchEnded = (try? await batches.next()) == nil
            var unit: Void = ()
            let lent = (try? await source.forEachBorrowedPacket(maxCount: 4, state: &unit) { _, _ in }) ?? -1
            return (read, afterCancel, batchEnded, lent)
        }.value
        #expect(observed.0 == 10)
        #expect(observed.1)
        #expect(observed.2)
        #expect(observed.3 == 0)

        // Outside the cancelled task the source is still stopped.
        #expect(try await readAll(source).isEmpty)
    }

    @Test("close() ends every read path; closing twice is fine", arguments: SourceFactory.all)
    func closeEndsReads(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)
        let closable = try #require(source as? any ClosablePacketSource)

        var some: [CapturedPacket] = []
        let lent = try await source.forEachBorrowedPacket(maxCount: 3, state: &some) {
            $1.append($0.toCapturedPacket())
        }
        #expect(lent == 3)
        closable.close()
        closable.close()
        #expect(try await readAll(source).isEmpty)
        #expect(try await readAllBatched(source, maxCount: 4).isEmpty)
        #expect(try await readAllBorrowed(source, maxCount: 4).isEmpty)
        // What was already read stays valid.
        #expect(keys(some) == Array(Self.expected.prefix(3)))
    }

    @Test("a borrowed body may close its own source", arguments: SourceFactory.all)
    func closeFromBody(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)
        let closable = try #require(source as? any ClosablePacketSource)

        var firsts: [UInt8] = []
        let lent = try await source.forEachBorrowedPacket(maxCount: 64, state: &firsts) { view, firsts in
            firsts.append(view.copyData()[0])
            if firsts.count == 5 { closable.close() }  // during the third packet
            // The view stays usable for the rest of this call.
            firsts.append(view.copyData()[0])
        }
        #expect(lent == 3)
        #expect(firsts == [0, 0, 1, 1, 2, 2])
        #expect(try await readAll(source).isEmpty)
    }

    @Test("borrowed iteration threads a DecodedStack through caller-local state", arguments: SourceFactory.all)
    func borrowedDecodedStack(_ factory: SourceFactory) async throws {
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)
        let decoder = StackDecoder()

        // No lock and no class box: the stack and the results are plain locals.
        var state = (stack: DecodedStack(), times: [Int64](), lengths: [Int]())
        while try await source.forEachBorrowedPacket(maxCount: 32, state: &state, { view, state in
            decoder.decode(view, into: &state.stack)
            state.times.append(state.stack.timestampNanoseconds ?? -1)
            state.lengths.append(view.count)
        }) > 0 {}
        #expect(state.times == SourceFixture.packets.map(\.info.timestampNanoseconds))
        #expect(state.lengths == SourceFixture.packets.map(\.data.count))
        #expect(state.stack.linkType == .ethernet)
    }

    @Test("an error thrown by the body is rethrown and the state comes back", arguments: SourceFactory.all)
    func bodyErrorReturnsState(_ factory: SourceFactory) async throws {
        struct Stop: Error {}
        let url = try SourceFixture.write(factory.format)
        defer { try? FileManager.default.removeItem(at: url) }
        let source = try factory.open(url)

        var seen: [Int] = []
        await #expect(throws: Stop.self) {
            _ = try await source.forEachBorrowedPacket(maxCount: 64, state: &seen) { view, seen in
                seen.append(view.count)
                if seen.count == 3 { throw Stop() }
            }
        }
        #expect(seen.count == 3)
        // The packet that failed counts as consumed; reading continues after it.
        let rest = try await readAll(source)
        #expect(keys(rest) == Array(Self.expected.dropFirst(3)))
    }

    @Test("capability protocols are adopted where they apply")
    func capabilities() throws {
        let url = try SourceFixture.write(.pcap)
        defer { try? FileManager.default.removeItem(at: url) }
        let pcap: any PacketSource = try PcapFileReader(url: url)
        let pure: any PacketSource = try CaptureFileReader(contentsOf: url)
        #expect(pcap is any ClosablePacketSource)
        #expect(pcap is any FilterablePacketSource)
        #expect(!(pcap is any StatisticsReportingPacketSource))
        #expect(pure is any ClosablePacketSource)
        #expect(!(pure is any FilterablePacketSource))
        #expect(!(pure is any StatisticsReportingPacketSource))
        // LiveCapture's conformances, checked statically (opening needs root).
        func requiresAll<S: ClosablePacketSource & FilterablePacketSource & StatisticsReportingPacketSource>(
            _: S.Type
        ) {}
        requiresAll(LiveCapture.self)
    }

    @Test("a filter set through FilterablePacketSource applies to every read path")
    func genericFilter() async throws {
        // Two Ethernet/IPv4/UDP packets, one to port 53 and one to port 54.
        let dns = BPFFilterTests.goldenPacket()
        var other = Array(dns.data)
        other[14 + 20 + 3] = 54  // UDP destination port low byte
        let packets = [dns, CapturedPacket(data: Data(other), info: dns.info, linkType: .ethernet)]
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        try CaptureFileWriter.encode(packets: packets + packets, linkType: .ethernet, format: .pcap)
            .write(to: url)

        func filtered(_ read: (any PacketSource) async throws -> [CapturedPacket]) async throws -> Int {
            let source = try PcapFileReader(url: url)
            let filterable: any FilterablePacketSource = source
            try filterable.setFilter("udp dst port 53")
            return try await read(source).count
        }
        #expect(try await filtered(readAll) == 2)
        #expect(try await filtered { try await readAllBatched($0, maxCount: 3) } == 2)
        #expect(try await filtered { try await readAllBorrowed($0, maxCount: 3) } == 2)
    }
}

/// Collects a batch sequence obtained elsewhere (for the no-argument
/// `packetBatches()` convenience).
func readAllBatched(_ batches: PacketBatchSequence, into start: [CapturedPacket]) async throws -> [CapturedPacket] {
    var packets = start
    for try await batch in batches { packets += batch }
    return packets
}
