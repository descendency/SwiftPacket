import Foundation
import Testing
@testable import SwiftPacketCore

/// Header fields of capture files that are easy to misread or to lose.
@Suite("Capture file fields")
struct CaptureFileFieldTests {
    private static func packet(
        _ bytes: [UInt8], comment: String? = nil, direction: PacketDirection? = nil
    ) -> CapturedPacket {
        CapturedPacket(
            data: Data(bytes),
            info: CaptureInfo(
                timestampNanoseconds: 1_000_000_000, captureLength: bytes.count,
                originalLength: bytes.count, comment: comment, direction: direction),
            linkType: .ethernet)
    }

    private static func read(_ data: Data) async throws -> [CapturedPacket] {
        var packets: [CapturedPacket] = []
        for try await packet in try CaptureFileReader(data: data).packets() { packets.append(packet) }
        return packets
    }

    private static func words(_ values: [UInt32]) -> Data {
        var out = Data()
        for value in values {
            withUnsafeBytes(of: value.littleEndian) { out.append(contentsOf: $0) }
        }
        return out
    }

    @Test("link types whose file number differs from the DLT value are translated both ways",
        arguments: [(11, 100), (12, 101), (15, 102), (16, 103), (19, 106), (1, 1), (113, 113), (276, 276)]
            as [(Int32, Int32)])
    func fileLinkTypes(dlt: Int32, file: Int32) throws {
        #expect(LinkType(rawValue: dlt).fileValue == file)
        #expect(LinkType(fileValue: file).rawValue == dlt)
        for format in [CaptureFileFormat.pcap, .pcapng] {
            let data = CaptureFileWriter.encode(packets: [], linkType: LinkType(rawValue: dlt), format: format)
            #expect(try CaptureFileReader(data: data).linkType.rawValue == dlt)
        }
    }

    @Test("frame-check-sequence bits in a classic pcap header are not part of the link type")
    func frameCheckSequenceBits() throws {
        // FCS length 4 (in 16-bit units, 2) with the "present" bit.
        let network: UInt32 = 0x2400_0000 | 1
        let header = Self.words([0xA1B2_C3D4, 0x0004_0002, 0, 0, 65_535, network])
        #expect(try CaptureFileReader(data: header).linkType == .ethernet)
    }

    @Test("a packet's comment and direction survive a pcapng round trip")
    func commentAndDirection() async throws {
        let packets = [
            Self.packet([1, 2, 3], comment: "first", direction: .inbound),
            Self.packet([4], direction: .outbound),
            Self.packet([5, 6]),
        ]
        let read = try await Self.read(CaptureFileWriter.encode(packets: packets, linkType: .ethernet))
        #expect(read.map(\.info.comment) == ["first", nil, nil])
        #expect(read.map(\.info.direction) == [.inbound, .outbound, nil])
        #expect(read.map(\.data) == packets.map(\.data))
    }

    @Test("a comment passed to write replaces the packet's, and an oversized one is cut")
    func explicitComment() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-comment-\(UUID().uuidString).pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        try writer.write(Self.packet([1], comment: "own"), comment: "given")
        try writer.write(Self.packet([2], comment: String(repeating: "c", count: 70_000)))
        try writer.write(Self.packet([3], comment: "after"))
        writer.close()
        let read = try await Self.read(Data(contentsOf: url))
        #expect(read.map { $0.info.comment?.count } == [5, 65_532, 5])
        #expect(read.first?.info.comment == "given")
        #expect(read.last?.info.comment == "after")
    }

    @Test("a Simple Packet Block is limited to the interface's snap length", arguments: [5, 0] as [UInt32])
    func simplePacketBlock(snapLength: UInt32) async throws {
        var data = Self.words([0x0A0D_0D0A, 28, 0x1A2B_3C4D, 1, 0xFFFF_FFFF, 0xFFFF_FFFF, 28])
        data += Self.words([1, 20, 1, snapLength, 20])
        // Original length 9; with snap length 5 the block holds 5 bytes + 3 of padding.
        let stored: UInt8 = snapLength == 5 ? 8 : 12
        let captured: UInt8 = snapLength == 5 ? 5 : 9
        let total = 16 + UInt32(stored)
        data += Self.words([3, total, 9])
        data += Data(1...stored)
        data += Self.words([total])
        let read = try await Self.read(data)
        #expect(read.count == 1)
        #expect(read.first?.data == Data(1...captured))
        #expect(read.first?.info.originalLength == 9)
    }
}
