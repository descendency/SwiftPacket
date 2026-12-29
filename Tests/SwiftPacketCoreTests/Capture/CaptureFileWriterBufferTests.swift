import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

/// `CaptureFileWriter` holds recent packets in memory; they must reach the
/// file at every point where a caller can expect them to.
@Suite("Capture file writer buffering")
struct CaptureFileWriterBufferTests {
    private static func packet(_ index: Int, size: Int = 100) -> CapturedPacket {
        CapturedPacket(
            data: Data(repeating: UInt8(truncatingIfNeeded: index), count: size),
            info: CaptureInfo(
                timestampNanoseconds: Int64(index) * 1_000, captureLength: size, originalLength: size),
            linkType: .ethernet)
    }

    /// The numbers of the packets in the file as it is now.
    private static func indices(in url: URL) throws -> [Int] {
        try CaptureFile.read(Data(contentsOf: url)).map { Int($0.info.timestampNanoseconds / 1_000) }
    }

    @Test("the header is written at once, packets by flush and close", arguments: [CaptureFileFormat.pcap, .pcapng])
    func flushAndClose(format: CaptureFileFormat) throws {
        let url = TestFiles.temporaryURL("cap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format)
        #expect(try Self.indices(in: url) == [])

        try writer.write(Self.packet(0))
        try writer.flush()
        #expect(try Self.indices(in: url) == [0])

        try writer.write(Self.packet(1))
        writer.close()
        #expect(try Self.indices(in: url) == [0, 1])
        #expect(throws: CaptureFileWriteError.closed) { try writer.write(Self.packet(2)) }
    }

    @Test("a writer that is only released still writes everything")
    func release() throws {
        let url = TestFiles.temporaryURL("cap")
        defer { try? FileManager.default.removeItem(at: url) }
        do {
            let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
            for index in 0..<3 { try writer.write(Self.packet(index)) }
        }
        #expect(try Self.indices(in: url) == [0, 1, 2])
    }

    @Test("many packets, some larger than the buffer, equal the in-memory encoding", arguments: [CaptureFileFormat.pcap, .pcapng])
    func matchesEncode(format: CaptureFileFormat) throws {
        let url = TestFiles.temporaryURL("cap")
        defer { try? FileManager.default.removeItem(at: url) }
        let packets = (0..<1_000).map { (index: Int) -> CapturedPacket in
            let size: Int = index % 250 == 7 ? 524_289 : index % 301
            return Self.packet(index, size: size)
        }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format)
        for packet in packets { try writer.write(packet) }
        writer.close()
        let encoded = CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: format)
        #expect(try Data(contentsOf: url) == encoded)
        #expect(try CaptureFile.read(encoded).map(\.data) == packets.map(\.data))
    }

    @Test("borrowed packets are written like owned ones", arguments: [CaptureFileFormat.pcap, .pcapng])
    func borrowedPackets(format: CaptureFileFormat) throws {
        let packets = (0..<9).map { (size: Int) -> CapturedPacket in
            let comment: String? = size == 3 ? "three" : nil
            let direction: PacketDirection? = size == 4 ? .outbound : nil
            let info = CaptureInfo(
                timestampNanoseconds: Int64(size) * 1_000_001_000, captureLength: size,
                originalLength: size * 2, comment: comment, direction: direction)
            return CapturedPacket(data: Data(repeating: UInt8(size), count: size), info: info, linkType: .ethernet)
        }
        let expected = CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: format)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format)
        for packet in packets {
            try packet.withBorrowedView { try writer.write($0) }
        }
        writer.close()
        #expect(try Data(contentsOf: url) == expected)
    }
}
