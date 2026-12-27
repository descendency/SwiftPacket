import Foundation
import Testing
import SwiftPacketCapture
@testable import SwiftPacketCore
import SwiftPacketTestSupport

/// Packets must not go missing when a savefile is damaged or a loop over a
/// source is left early.
@Suite("Capture recovery")
struct CaptureRecoveryTests {
    private typealias Fixture = CaptureReadAheadTests

    /// A capture whose last record is cut short, and its number of whole packets.
    private static func truncatedCapture() throws -> (url: URL, whole: Int) {
        let url = try Fixture.writeCapture()
        let data = try Data(contentsOf: url)
        try data.dropLast(1).write(to: url)
        return (url, Fixture.count - 1)
    }

    @Test("a truncated savefile yields every whole packet and then throws")
    func truncatedSavefile() async throws {
        let (url, whole) = try Self.truncatedCapture()
        defer { try? FileManager.default.removeItem(at: url) }

        var packets: [CapturedPacket] = []
        await #expect(throws: PcapError.self) {
            for try await packet in try PcapFileReader(url: url).packets() { packets.append(packet) }
        }
        #expect(Fixture.indices(of: packets) == Array(0..<whole))
    }

    @Test("borrowed reads of a truncated savefile also yield every whole packet")
    func truncatedSavefileBorrowed() async throws {
        let (url, whole) = try Self.truncatedCapture()
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try PcapFileReader(url: url)
        var seen = 0
        await #expect(throws: PcapError.self) {
            while try await reader.forEachBorrowedPacket(maxCount: 64, state: &seen, { _, n in n += 1 }) > 0 {}
        }
        #expect(seen == whole)
    }

    /// Leaves a loop after three packets, then reads on in each possible way.
    private static func resume(_ source: some PacketSource) async throws -> [Int] {
        var packets: [CapturedPacket] = []
        for try await packet in source.packets() {
            packets.append(packet)
            if packets.count == 3 { break }
        }
        var borrowed: [CapturedPacket] = []
        _ = try await source.forEachBorrowedPacket(maxCount: 5, state: &borrowed) { view, out in
            out.append(view.toCapturedPacket())
        }
        packets += borrowed
        // Leave again, with packets still handed back from the first time.
        for try await packet in source.packets() {
            packets.append(packet)
            if packets.count == 10 { break }
        }
        for try await packet in source.packets() { packets.append(packet) }
        return Fixture.indices(of: packets)
    }

    @Test("leaving a loop early loses nothing: libpcap savefile")
    func resumePcapFile() async throws {
        let url = try Fixture.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }
        let indices = try await Self.resume(try PcapFileReader(url: url))
        #expect(indices == Array(0..<Fixture.count))
    }

    @Test("leaving a loop early loses nothing: pure-Swift reader")
    func resumeCaptureFile() async throws {
        let url = try Fixture.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }
        let indices = try await Self.resume(try CaptureFileReader(contentsOf: url))
        #expect(indices == Array(0..<Fixture.count))
    }

    @Test("a filter set after leaving a loop applies to the packets handed back")
    func filterAppliesToReturnedPackets() async throws {
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try PcapFileWriter(path: url.path, linkType: .ethernet)
        for index in 0..<20 {
            let port: UInt16 = index % 2 == 0 ? 53 : 80
            let frame = try serializeLayers([
                Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
                IPv4(
                    proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1),
                    destinationAddress: IPv4Address(10, 0, 0, 2)),
                UDP(sourcePort: 1000, destinationPort: port),
            ])
            let info = CaptureInfo(
                timestampNanoseconds: 0, captureLength: frame.count, originalLength: frame.count)
            writer.write(CapturedPacket(data: frame, info: info, linkType: .ethernet))
        }
        writer.close()

        let reader = try PcapFileReader(url: url)
        for try await _ in reader.packets() { break }
        try reader.setFilter("udp port 80")
        var ports: [UInt16] = []
        for try await packet in reader.packets() {
            let udp = try #require(packet.decoded(using: .standard).layer(UDP.self))
            ports.append(udp.destinationPort)
        }
        #expect(ports == [UInt16](repeating: 80, count: 10))
    }

    @Test("both readers and both writers agree on the raw-IP link type")
    func rawLinkTypeRoundTrip() async throws {
        let packet = CapturedPacket(
            data: Data([0x45, 0, 0, 20]),
            info: CaptureInfo(timestampNanoseconds: 0, captureLength: 4, originalLength: 4),
            linkType: .raw)
        let byLibpcap = TestFiles.temporaryURL("pcap")
        let bySwift = TestFiles.temporaryURL("pcap")
        defer {
            try? FileManager.default.removeItem(at: byLibpcap)
            try? FileManager.default.removeItem(at: bySwift)
        }
        let pcapWriter = try PcapFileWriter(path: byLibpcap.path, linkType: .raw)
        pcapWriter.write(packet)
        pcapWriter.close()
        let swiftWriter = try CaptureFileWriter(url: bySwift, linkType: .raw)
        try swiftWriter.write(packet)
        swiftWriter.close()

        for url in [byLibpcap, bySwift] {
            let header = try Data(contentsOf: url)
            #expect(Array(header[20..<24]) == [101, 0, 0, 0])
            #expect(try PcapFileReader(url: url).linkType == .raw)
            #expect(try CaptureFileReader(contentsOf: url).linkType == .raw)
        }
    }
}
