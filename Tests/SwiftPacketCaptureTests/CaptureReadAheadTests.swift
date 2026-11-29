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

    // Keeps the deprecated `withNextBorrowedPacket` covered.
    @Test("SP-25 & SP-29: Batched pcap_dispatch reads and zero-copy BorrowedPacketView decoding")
    @available(*, deprecated, message: "exercises deprecated withNextBorrowedPacket")
    func batchedAndBorrowedPcapReads() async throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-sp25-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tmp) }

        let frame = try serializeLayers([
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
            IPv4(ttl: 64, proto: .udp, sourceAddress: IPv4Address(10, 1, 2, 3), destinationAddress: IPv4Address(10, 1, 2, 4)),
            UDP(sourcePort: 1111, destinationPort: 2222),
            Payload(Data("batch-test".utf8)),
        ])
        let writer = try PcapFileWriter(path: tmp.path, linkType: .ethernet)
        for i in 0..<5 {
            writer.write(CapturedPacket(
                data: frame,
                info: CaptureInfo(timestamp: Date(timeIntervalSince1970: Double(1000 + i)), captureLength: frame.count, originalLength: frame.count),
                linkType: .ethernet))
        }
        writer.close()

        // SP-25: Batched read with maxCount = 2 -> [2, 2, 1]
        let batchReader = try PcapFileReader(url: tmp)
        var batchSizes: [Int] = []
        for try await batch in batchReader.packetBatches(maxCount: 2) {
            batchSizes.append(batch.count)
        }
        #expect(batchSizes == [2, 2, 1])

        // SP-29: BorrowedPacketView + StackDecoder.decode(_:into:)
        let borrowReader = try PcapFileReader(url: tmp)
        let decoder = StackDecoder()
        let firstPort: UInt16? = try await borrowReader.withNextBorrowedPacket { view in
            var stack = DecodedStack()
            decoder.decode(view, into: &stack)
            return stack.udp?.destinationPort ?? 0
        }
        #expect(firstPort == 2222)
    }
}
