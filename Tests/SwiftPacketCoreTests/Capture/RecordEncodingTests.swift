import Foundation
import SwiftPacketCore
import SwiftPacketTestSupport
import Testing

@Suite("Capture record wire format")
struct RecordEncodingTests {
    private func words(_ values: UInt32...) -> [UInt8] {
        values.flatMap { value in (0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) } }
    }

    @Test("Exact record bytes at every padding residue and both timestamp precisions",
        arguments: [TimestampPrecision.microsecond, .nanosecond])
    func records(precision: TimestampPrecision) throws {
        let nanos: Int64 = 4_000_000_123_456_789
        let ticks = UInt64(precision == .nanosecond ? nanos : nanos / 1000)
        for format in [CaptureFileFormat.pcap, .pcapng] {
            let url = TestFiles.temporaryURL("capture")
            defer { try? FileManager.default.removeItem(at: url) }
            let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format,
                timestampPrecision: precision)
            var expected = try Data(contentsOf: url)
            var packets: [CapturedPacket] = []
            for size in [0, 1, 2, 3, 4, 15, 31, 256, 65535, 262145] {
                let data = Data(repeating: 0xBA, count: size + 1).dropFirst()
                let info = CaptureInfo(timestampNanoseconds: nanos, captureLength: size,
                    originalLength: size + 23)
                let packet = CapturedPacket(data: data, info: info, linkType: .ethernet)
                packets.append(packet)
                try packet.withBorrowedView { try writer.write($0) }
                let n = UInt32(size)
                switch format {
                case .pcap:
                    let fraction: UInt32 = precision == .nanosecond ? 123456789 : 123456
                    expected += words(4000000, fraction, n, n + 23)
                    expected += data
                case .pcapng:
                    let padding = (4 - size % 4) % 4
                    let length = UInt32(size + 32 + padding)
                    expected += words(6, length, 0, UInt32(ticks >> 32), UInt32(truncatingIfNeeded: ticks), n, n + 23)
                    expected += data
                    expected += Data(count: padding)
                    expected += words(length)
                }
            }
            try writer.flush()
            writer.close()
            let disk = try Data(contentsOf: url)
            #expect(disk == expected)
            let memory = CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: format,
                timestampPrecision: precision)
            #expect(memory == expected)
        }
    }

    @Test("Empty override removes comments while direction and interface survive")
    func options() throws {
        let url = TestFiles.temporaryURL("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        let id = try writer.addInterface(linkType: .ethernet)
        for direction in [nil, PacketDirection.inbound, .outbound] {
            let info = CaptureInfo(timestampNanoseconds: 0, captureLength: 3, originalLength: 3,
                comment: "original", direction: direction)
            let packet = CapturedPacket(data: Data([1, 2, 3]), info: info, linkType: .ethernet)
            for comment in ["", nil, "updated"] {
                try writer.write(packet, interfaceID: id, comment: comment)
            }
        }
        writer.close()
        let packets = try CaptureFile.read(Data(contentsOf: url))
        #expect(packets.count == 9)
        for (index, packet) in packets.enumerated() {
            #expect(packet.info.interfaceID == id)
            #expect(packet.info.comment == [nil, "original", "updated"][index % 3])
            #expect(packet.info.direction == [nil, PacketDirection.inbound, .outbound][index / 3])
        }
    }
}
