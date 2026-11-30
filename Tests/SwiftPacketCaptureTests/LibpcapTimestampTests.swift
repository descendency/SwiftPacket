import Foundation
import Testing

import SwiftPacketCapture
import SwiftPacketCore
import SwiftPacketTestSupport

/// Exact nanosecond timestamps through libpcap: `PcapFileWriter` at both
/// precisions, and `PcapFileReader` (opened at nanosecond precision) on
/// microsecond, nanosecond, and pcapng files.
@Suite("libpcap timestamps (integer nanoseconds)")
struct LibpcapTimestampTests {
    static let frame = Data((0..<60).map { UInt8($0) })

    static let nanosecondValues: [Int64] = [
        0, 1, 999_999_999,
        1_700_000_000_000_000_001,
        1_700_000_000_123_456_789,
        1_700_000_000_999_999_999,
    ]
    static let microsecondValues: [Int64] = [
        0, 1_000, 999_999_000,
        1_700_000_000_000_001_000,  // came back as …000_000 through the old Double path
        1_700_000_000_123_456_000,
        1_700_000_000_999_999_000,
    ]

    static func packet(_ nanoseconds: Int64) -> CapturedPacket {
        CapturedPacket(
            data: frame,
            info: CaptureInfo(
                timestampNanoseconds: nanoseconds, captureLength: frame.count,
                originalLength: frame.count),
            linkType: .ethernet)
    }

    static func writeWithLibpcap(_ values: [Int64], precision: TimestampPrecision) throws -> URL {
        let url = TestFiles.temporaryURL("pcap")
        let writer = try PcapFileWriter(
            path: url.path, linkType: .ethernet, timestampPrecision: precision)
        #expect(writer.timestampPrecision == precision)
        for value in values { writer.write(packet(value)) }
        writer.close()
        return url
    }

    static func readWithLibpcap(_ url: URL) async throws -> [Int64] {
        let reader = try PcapFileReader(url: url)
        #expect(reader.timestampPrecision == .nanosecond)
        var times: [Int64] = []
        for try await packet in reader.packets() {
            times.append(packet.info.timestampNanoseconds)
        }
        return times
    }

    @Test("PcapFileWriter nanosecond → PcapFileReader and CaptureFileReader exact")
    func libpcapNanosecondRoundTrip() async throws {
        let url = try Self.writeWithLibpcap(Self.nanosecondValues, precision: .nanosecond)
        defer { try? FileManager.default.removeItem(at: url) }
        let data = try Data(contentsOf: url)
        // The nanosecond magic, little-endian on this host.
        #expect(Array(data.prefix(4)) == [0x4D, 0x3C, 0xB2, 0xA1])
        #expect(try await Self.readWithLibpcap(url) == Self.nanosecondValues)
        #expect(try CaptureFileReader(data: data).parsedPackets.map(\.info.timestampNanoseconds)
            == Self.nanosecondValues)
    }

    @Test("PcapFileWriter microsecond → PcapFileReader and CaptureFileReader exact")
    func libpcapMicrosecondRoundTrip() async throws {
        let url = try Self.writeWithLibpcap(Self.microsecondValues, precision: .microsecond)
        defer { try? FileManager.default.removeItem(at: url) }
        let data = try Data(contentsOf: url)
        #expect(Array(data.prefix(4)) == [0xD4, 0xC3, 0xB2, 0xA1])
        #expect(try await Self.readWithLibpcap(url) == Self.microsecondValues)
        #expect(try CaptureFileReader(data: data).parsedPackets.map(\.info.timestampNanoseconds)
            == Self.microsecondValues)
    }

    @Test("PcapFileWriter microsecond truncates sub-microsecond time; pre-1970 writes 0")
    func libpcapMicrosecondTruncation() async throws {
        let url = try Self.writeWithLibpcap(
            [1_700_000_000_123_456_999, -1_000], precision: .microsecond)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(try await Self.readWithLibpcap(url) == [1_700_000_000_123_456_000, 0])
    }

    @Test("PcapFileReader keeps nanosecond savefiles and pcapng exact (no µs truncation)")
    func pcapFileReaderOnPureSwiftFiles() async throws {
        for (format, ext) in [(CaptureFileFormat.pcap, "pcap"), (.pcapng, "pcapng")] {
            for precision in [TimestampPrecision.nanosecond, .microsecond] {
                let values = precision == .nanosecond ? Self.nanosecondValues : Self.microsecondValues
                let url = TestFiles.temporaryURL(ext)
                defer { try? FileManager.default.removeItem(at: url) }
                try CaptureFileWriter.encode(
                    packets: values.map(Self.packet), linkType: .ethernet, format: format,
                    timestampPrecision: precision
                ).write(to: url)
                #expect(try await Self.readWithLibpcap(url) == values, "\(format) \(precision)")
            }
        }
    }

    @Test("batched and borrowed libpcap reads are exact too, and carry metadata into StackDecoder")
    func batchedAndBorrowed() async throws {
        let url = try Self.writeWithLibpcap(Self.nanosecondValues, precision: .nanosecond)
        defer { try? FileManager.default.removeItem(at: url) }

        var batched: [Int64] = []
        for try await batch in try PcapFileReader(url: url).packetBatches(maxCount: 4) {
            batched += batch.map(\.info.timestampNanoseconds)
        }
        #expect(batched == Self.nanosecondValues)

        let reader = try PcapFileReader(url: url)
        let decoder = StackDecoder()
        var state = (stack: DecodedStack(), results: [(Int64?, Int64, LinkType?)]())
        while try await reader.forEachBorrowedPacket(maxCount: 3, state: &state, { view, state in
            decoder.decode(view, into: &state.stack)
            state.results.append(
                (state.stack.timestampNanoseconds, view.info.timestampNanoseconds, state.stack.linkType))
            state.stack.reset()
        }) > 0 {}
        for result in state.results {
            #expect(result.0 == result.1)
            #expect(result.2 == .ethernet)
        }
        #expect(state.results.map(\.1) == Self.nanosecondValues)
    }
}
