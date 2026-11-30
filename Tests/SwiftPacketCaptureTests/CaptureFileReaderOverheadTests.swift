import Foundation
import Testing

import SwiftPacketCapture
import SwiftPacketCore

/// Covers the CaptureFileReader fast paths: zero-copy packet data, the
/// cached pcapng metadata scan, and CaptureInfo's integer-nanosecond timestamp.
@Suite("Capture file reader overhead")
struct CaptureFileReaderOverheadTests {
    static let frame = Data((0..<74).map { UInt8($0) })

    /// A pcapng with metadata blocks between packets and a per-packet comment.
    static func writePcapNG(packets: Int) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-overhead-\(UUID().uuidString).pcapng")
        let writer = try CaptureFileWriter(
            url: url, linkType: .ethernet, format: .pcapng, interfaceName: "en0")
        try writer.writeNameResolution([.ipv4(IPv4Address(10, 0, 0, 1), names: ["host.local"])])
        for index in 0..<packets {
            var bytes = frame
            bytes[0] = UInt8(truncatingIfNeeded: index)
            let info = CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 1_700_000_000 + Double(index) * 0.25),
                captureLength: bytes.count, originalLength: bytes.count)
            try writer.write(
                CapturedPacket(data: bytes, info: info, linkType: .ethernet),
                comment: index == 3 ? "third" : nil)
            if index == packets / 2 {
                try writer.writeDecryptionSecrets(
                    PcapNGDecryptionSecrets(
                        secretsType: PcapNGDecryptionSecrets.tlsKeyLogType,
                        data: Data("CLIENT_RANDOM aa bb\n".utf8)))
            }
        }
        try writer.writeStatistics(received: 10, dropped: 1)
        writer.close()
        return url
    }

    static func collect(_ reader: CaptureFileReader) async throws -> [CapturedPacket] {
        var packets: [CapturedPacket] = []
        for try await packet in reader.packets() { packets.append(packet) }
        return packets
    }

    @Test("copiesPacketData: false yields the same packets as copying, as slices")
    func zeroCopyMatchesCopy() async throws {
        let url = try Self.writePcapNG(packets: 150)
        defer { try? FileManager.default.removeItem(at: url) }

        let copied = try await Self.collect(try CaptureFileReader(contentsOf: url))
        let shared = try await Self.collect(
            try CaptureFileReader(contentsOf: url, copiesPacketData: false))

        #expect(copied.count == 150)
        #expect(shared.count == copied.count)
        for (a, b) in zip(copied, shared) {
            #expect(a.data == b.data)
            #expect(a.info == b.info)
            #expect(a.linkType == b.linkType)
        }
        #expect(copied.allSatisfy { $0.data.startIndex == 0 })
        // Shared data are slices of the file: indices are file offsets.
        #expect(shared.allSatisfy { $0.data.startIndex > 0 })
        #expect(shared[3].info.comment == "third")

        // Decoders index from startIndex, so slices decode identically.
        for (a, b) in zip(copied.prefix(10), shared.prefix(10)) {
            #expect(a.decoded(using: .standard).summary == b.decoded(using: .standard).summary)
        }
    }

    @Test("zero-copy classic pcap matches copying")
    func zeroCopyClassicPcap() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-overhead-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PcapFileWriter(path: url.path, linkType: .ethernet)
        for index in 0..<70 {
            var bytes = Self.frame
            bytes[1] = UInt8(index)
            writer.write(
                CapturedPacket(
                    data: bytes,
                    info: CaptureInfo(
                        timestamp: Date(timeIntervalSince1970: 1_000 + Double(index)),
                        captureLength: bytes.count, originalLength: bytes.count),
                    linkType: .ethernet))
        }
        writer.close()

        let copied = try await Self.collect(try CaptureFileReader(contentsOf: url))
        let shared = try await Self.collect(
            try CaptureFileReader(contentsOf: url, copiesPacketData: false))
        #expect(copied.count == 70)
        #expect(copied.map(\.data) == shared.map(\.data))
        #expect(copied.map(\.info) == shared.map(\.info))
    }

    @Test("cached pcapng metadata matches a direct scan and is stable")
    func metadataCached() throws {
        let url = try Self.writePcapNG(packets: 20)
        defer { try? FileManager.default.removeItem(at: url) }
        let data = try Data(contentsOf: url)
        let direct = try CaptureFile.readPcapNGFullMetadata(data)
        let partial = try CaptureFile.readPcapNGMetadata(data)

        let reader = try CaptureFileReader(data: data)
        for _ in 0..<3 {
            #expect(reader.interfaceDescriptions == direct.interfaceDescriptions)
            #expect(reader.interfaceStatistics == direct.interfaceStatistics)
            #expect(reader.nameRecords == partial.nameRecords)
            #expect(reader.decryptionSecrets == partial.decryptionSecrets)
        }
        #expect(reader.interfaceDescriptions.first?.name == "en0")
        #expect(reader.nameRecords.count == 1)
        #expect(reader.decryptionSecrets.first?.utf8String == "CLIENT_RANDOM aa bb\n")
        #expect(reader.interfaceStatistics.first?.received == 10)
    }

    @Test("CaptureInfo.timestamp round-trips a Date to the nanosecond (exactly away from 2001)")
    func timestampExact() {
        // Storage is integer nanoseconds since 1970 (it used to be the
        // Date's own Double, which round-tripped bit-exactly). A Date now
        // comes back identical when its own resolution is coarser than 1 ns
        // (more than ~97 days from 2001-01-01), and to the nearest
        // nanosecond otherwise; out-of-range Dates saturate.
        let exact = [
            Date(timeIntervalSince1970: 1_700_000_000.123_456_789),
            Date(timeIntervalSince1970: 0),
            Date(timeIntervalSince1970: -1_000_000_000.25),
            Date(timeIntervalSinceReferenceDate: 8_400_000.1),
        ]
        for date in exact {
            let info = CaptureInfo(timestamp: date, captureLength: 1, originalLength: 1)
            #expect(info.timestamp == date)
            #expect(info.timestamp.timeIntervalSinceReferenceDate == date.timeIntervalSinceReferenceDate)
            #expect(info == CaptureInfo(timestamp: date, captureLength: 1, originalLength: 1))
        }
        let nearReference = [
            Date(timeIntervalSinceReferenceDate: 0),
            Date(timeIntervalSinceReferenceDate: 0.1 + 0.2),
            Date(timeIntervalSinceReferenceDate: -12_345.678),
        ]
        for date in nearReference {
            let info = CaptureInfo(timestamp: date, captureLength: 1, originalLength: 1)
            #expect(abs(info.timestamp.timeIntervalSince(date)) <= 0.5e-9)
        }
        #expect(
            CaptureInfo(timestamp: .distantFuture, captureLength: 1, originalLength: 1)
                .timestampNanoseconds == .max)
        #expect(
            CaptureInfo(timestamp: nearReference[0], captureLength: 1, originalLength: 1)
                != CaptureInfo(timestamp: nearReference[1], captureLength: 1, originalLength: 1))
    }
}
