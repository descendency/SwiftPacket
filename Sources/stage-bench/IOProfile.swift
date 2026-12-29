import Foundation
import SwiftPacket

/// Compare pure encoding with synchronized output and isolate checksum sizes.
func ioProfile(_ harness: inout Harness) throws {
    let packets = Traffic.frames(count: 20_000)
    let source = CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: .pcap)
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: url) }
    for format in [CaptureFileFormat.pcap, .pcapng] {
        let expected = CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: format)
        harness.measure("Encode", "\(format)", operations: packets.count) {
            CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: format).count
        }
        for borrowed in [false, true] {
            try harness.measure(borrowed ? "Read and write" : "Write", "\(format)", operations: packets.count) {
                let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format)
                if borrowed {
                    let reader = try CaptureFileReader(data: source)
                    let count = try reader.forEachBorrowedPacket { try writer.write($0) }
                    precondition(count == packets.count)
                } else {
                    for packet in packets { try writer.write(packet) }
                }
                try writer.flush()
                writer.close()
                return packets.count
            }
            let actual = try Data(contentsOf: url)
            precondition(actual == expected, "Output mismatch for \(format)")
        }
    }
    var random = Random(state: 98)
    for size in [20, 32, 64, 128, 511, 1460, 9000, 262145] {
        let bytes = Data(random.bytes(size + 1)).dropFirst()
        harness.measure("Internet sum", "\(size) B") { Int(internetChecksum(bytes)) }
    }
}
