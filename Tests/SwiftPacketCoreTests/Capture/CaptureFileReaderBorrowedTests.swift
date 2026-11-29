import Foundation
import Testing

@testable import SwiftPacketCore
import SwiftPacketTestSupport

/// The pure-Swift reader's borrowed reads (synchronous and through
/// `PacketSource`), `close()`, and its typed file errors. The cross-source
/// conformance suite lives in SwiftPacketCaptureTests, next to the libpcap
/// reader it compares against.
@Suite("CaptureFileReader borrowed reads, close, and errors")
struct CaptureFileReaderBorrowedTests {
    static let packets: [CapturedPacket] = (0..<200).map { index in
        let data = Data([UInt8(truncatingIfNeeded: index)] + [UInt8](repeating: 7, count: index % 30))
        return CapturedPacket(
            data: data,
            info: CaptureInfo(
                timestampNanoseconds: 1_000_000_000 * Int64(index) + 123,
                captureLength: data.count, originalLength: data.count),
            linkType: .ethernet)
    }

    static func encoded(_ format: CaptureFileFormat) throws -> Data {
        CaptureFileWriter.encode(
            packets: packets, linkType: .ethernet, format: format, timestampPrecision: .nanosecond)
    }

    @Test("the synchronous borrowed read sees every packet, with plain local state", arguments: [
        CaptureFileFormat.pcap, .pcapng,
    ])
    func synchronousReadsEverything(_ format: CaptureFileFormat) throws {
        let reader = try CaptureFileReader(data: Self.encoded(format))
        // Ordinary mutable locals, mutated directly from a non-Sendable body.
        var copies: [CapturedPacket] = []
        var stack = DecodedStack()
        var times: [Int64] = []
        let decoder = StackDecoder()
        let lent = reader.forEachBorrowedPacket { view in
            copies.append(view.toCapturedPacket())
            decoder.decode(view, into: &stack)
            times.append(stack.timestampNanoseconds ?? -1)
        }
        #expect(lent == Self.packets.count)
        #expect(copies.map(\.data) == Self.packets.map(\.data))
        #expect(copies.map(\.info.timestampNanoseconds) == Self.packets.map(\.info.timestampNanoseconds))
        #expect(times == Self.packets.map(\.info.timestampNanoseconds))
        #expect(reader.forEachBorrowedPacket { _ in } == 0)
    }

    @Test("views point into the reader's buffer: no copy")
    func zeroCopy() throws {
        let bytes = try Self.encoded(.pcap)
        let reader = try CaptureFileReader(data: bytes)
        let range = bytes.withUnsafeBytes { raw -> ClosedRange<UInt> in
            let base = UInt(bitPattern: raw.baseAddress)
            return base...(base + UInt(raw.count))
        }
        var inside = 0
        reader.forEachBorrowedPacket { view in
            let address = view.withUnsafeBytes { UInt(bitPattern: $0.baseAddress) }
            if range.contains(address) { inside += 1 }
        }
        #expect(inside == Self.packets.count)
    }

    @Test("maxCount limits each call; reads continue where the last stopped")
    func maxCountAndContinuation() async throws {
        let reader = try CaptureFileReader(data: Self.encoded(.pcapng))
        var firsts: [UInt8] = []
        let lentFirst = reader.forEachBorrowedPacket(maxCount: 3) { view in
            firsts.append(view.withUnsafeBytes { $0[0] })
        }
        var more: [UInt8] = []
        let lentMore = try await reader.forEachBorrowedPacket(maxCount: 2, state: &more) { view, more in
            more.append(view.withUnsafeBytes { $0[0] })
        }
        #expect(lentFirst == 3)
        #expect(lentMore == 2)
        var rest: [CapturedPacket] = []
        for try await packet in reader.packets() { rest.append(packet) }
        #expect(firsts == [0, 1, 2])
        #expect(more == [3, 4])
        #expect(rest.count == Self.packets.count - 5)
        #expect(rest.first?.data == Self.packets[5].data)
    }

    @Test("a body may close the reader it is reading from")
    func reentrantClose() throws {
        let reader = try CaptureFileReader(data: Self.encoded(.pcap))
        var seen = 0
        let lent = reader.forEachBorrowedPacket { view in
            seen += 1
            // The view stays valid after close: the batch keeps the buffer alive.
            #expect(view.copyData().first == UInt8(seen - 1))
            if seen == 4 { reader.close() }
            #expect(view.copyData().first == UInt8(seen - 1))
        }
        #expect(lent == 4)
        #expect(reader.forEachBorrowedPacket { _ in } == 0)
    }

    @Test("close() releases the buffer and ends every read")
    func closeReleases() async throws {
        let reader = try CaptureFileReader(data: Self.encoded(.pcapng))
        #expect(reader.interfaceDescriptions.count == 1)  // scanned before close
        #expect(reader.parsedPackets.count == Self.packets.count)
        reader.close()
        #expect(reader.engineData == nil)
        #expect(reader.parsedPackets.isEmpty)
        #expect(reader.interfaceDescriptions.count == 1)  // cached
        #expect(reader.forEachBorrowedPacket { _ in } == 0)
        var count = 0
        for try await _ in reader.packets() { count += 1 }
        #expect(count == 0)
    }

    @Test("a throwing body rethrows; the packet counts as consumed")
    func throwingBody() throws {
        struct Stop: Error {}
        let reader = try CaptureFileReader(data: Self.encoded(.pcap))
        var seen = 0
        #expect(throws: Stop.self) {
            try reader.forEachBorrowedPacket { _ in
                seen += 1
                if seen == 2 { throw Stop() }
            }
        }
        var next: UInt8?
        reader.forEachBorrowedPacket(maxCount: 1) { next = $0.copyData().first }
        #expect(next == 2)
    }

    // MARK: - Typed file errors

    @Test("a missing file is fileNotFound on every entry point")
    func missingFile() throws {
        let url = URL(fileURLWithPath: "/nonexistent/swiftpacket/\(UUID().uuidString).pcap")
        let expected = CaptureFileError.fileNotFound(path: url.path)
        #expect(throws: expected) { try CaptureFileReader(contentsOf: url) }
        #expect(throws: expected) { try CaptureFile.read(contentsOf: url) }
        #expect(throws: expected) { try CaptureFile.detectFormat(contentsOf: url) }
    }

    @Test("a directory is cannotOpen")
    func directoryCannotOpen() throws {
        let url = FileManager.default.temporaryDirectory
        do {
            _ = try CaptureFileReader(contentsOf: url)
            Issue.record("expected an error")
        } catch let CaptureFileError.cannotOpen(path, reason) {
            #expect(path == url.path)
            #expect(!reason.isEmpty)
        }
    }

    @Test("not a capture, and a truncated header, are distinguishable")
    func formatErrors() throws {
        let garbage = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: garbage) }
        try Data("hello, not a capture".utf8).write(to: garbage)
        #expect(throws: CaptureFileError.unrecognizedFormat) { try CaptureFileReader(contentsOf: garbage) }

        let truncated = try Self.encoded(.pcap).prefix(10)
        #expect(throws: CaptureFileError.truncatedHeader) { try CaptureFileReader(data: truncated) }
    }
}

extension CaptureFileReader {
    /// The reader's buffer (`nil` once closed), for tests.
    var engineData: Data? { packets().engineData }
}

extension PacketSequence {
    fileprivate var engineData: Data? { (engine as? StreamingCaptureEngine)?.data }
}
