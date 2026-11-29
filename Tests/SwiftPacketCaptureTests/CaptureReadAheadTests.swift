import Foundation
import Testing

import SwiftPacketCapture
@testable import SwiftPacketCore

/// `PacketSequence` reads ahead in batches of up to
/// `PacketSequence.AsyncIterator.readAhead` packets. These tests cross several
/// batch boundaries and check nothing is dropped, duplicated, or reordered.
@Suite("Capture read-ahead")
struct CaptureReadAheadTests {
    /// More than two full read-ahead batches plus a partial one.
    static let count = PacketSequence.AsyncIterator.readAhead * 2 + 7

    /// Writes `count` packets whose payload byte and timestamp encode their index.
    static func writeCapture() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-readahead-\(UUID().uuidString).pcap")
        let writer = try PcapFileWriter(path: url.path, linkType: .ethernet)
        for index in 0..<count {
            let data = Data([UInt8(truncatingIfNeeded: index), UInt8(truncatingIfNeeded: index >> 8)])
            writer.write(
                CapturedPacket(
                    data: data,
                    info: CaptureInfo(
                        timestamp: Date(timeIntervalSince1970: Double(1000 + index)),
                        captureLength: data.count, originalLength: data.count),
                    linkType: .ethernet))
        }
        writer.close()
        return url
    }

    static func indices(of packets: [CapturedPacket]) -> [Int] {
        packets.map { Int($0.data[$0.data.startIndex]) | Int($0.data[$0.data.startIndex + 1]) << 8 }
    }

    @Test("libpcap savefile reader yields every packet in order across batches")
    func pcapFileReaderOrder() async throws {
        let url = try Self.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }

        var packets: [CapturedPacket] = []
        for try await packet in try PcapFileReader(url: url).packets() {
            packets.append(packet)
        }
        #expect(Self.indices(of: packets) == Array(0..<Self.count))
        #expect(packets.last?.info.timestamp == Date(timeIntervalSince1970: Double(1000 + Self.count - 1)))
    }

    @Test("pure-Swift capture reader yields every packet in order across batches")
    func captureFileReaderOrder() async throws {
        let url = try Self.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }

        var packets: [CapturedPacket] = []
        for try await packet in try CaptureFileReader(contentsOf: url).packets() {
            packets.append(packet)
        }
        #expect(Self.indices(of: packets) == Array(0..<Self.count))
    }

    @Test("an exhausted iterator keeps returning nil")
    func exhaustedIteratorStaysDone() async throws {
        let url = try Self.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }

        var iterator = try PcapFileReader(url: url).packets().makeAsyncIterator()
        var seen = 0
        while try await iterator.next() != nil { seen += 1 }
        #expect(seen == Self.count)
        #expect(try await iterator.next() == nil)
    }
}
