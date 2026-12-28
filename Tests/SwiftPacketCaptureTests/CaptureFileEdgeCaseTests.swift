import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCapture
@testable import SwiftPacketCore

/// Little-endian capture files, built byte by byte.
private enum Bytes {
    static func u16(_ value: UInt16) -> [UInt8] { [UInt8(value & 0xFF), UInt8(value >> 8)] }
    static func u32(_ value: UInt32) -> [UInt8] { u16(UInt16(value & 0xFFFF)) + u16(UInt16(value >> 16)) }
    static func u64(_ value: UInt64) -> [UInt8] {
        u32(UInt32(truncatingIfNeeded: value)) + u32(UInt32(value >> 32))
    }
    static func padded(_ bytes: [UInt8]) -> [UInt8] {
        bytes + [UInt8](repeating: 0, count: (4 - bytes.count % 4) % 4)
    }
    static func join(_ parts: [UInt8]...) -> [UInt8] { Array(parts.joined()) }

    static func block(_ type: UInt32, _ body: [UInt8]) -> [UInt8] {
        let content = padded(body)
        let total = u32(UInt32(12 + content.count))
        return join(u32(type), total, content, total)
    }
    static func option(_ code: UInt16, _ value: [UInt8]) -> [UInt8] {
        join(u16(code), u16(UInt16(value.count)), padded(value))
    }
    static let section = block(0x0A0D_0D0A, join(u32(0x1A2B_3C4D), u16(1), u16(0), u64(.max)))
    static func interface(link: UInt16 = 1, options: [UInt8] = []) -> [UInt8] {
        block(1, join(u16(link), u16(0), u32(262_144), options.isEmpty ? [] : options + u32(0)))
    }
    static func packet(ticks: UInt64, _ data: [UInt8]) -> [UInt8] {
        let length = u32(UInt32(data.count))
        let times = join(u32(UInt32(ticks >> 32)), u32(UInt32(truncatingIfNeeded: ticks)))
        return block(6, join(u32(0), times, length, length, padded(data)))
    }

    static let pcapHeader = join(u32(0xA1B2_C3D4), u16(2), u16(4), u32(0), u32(0), u32(262_144), u32(1))
    static func record(seconds: UInt32 = 1, _ data: [UInt8], claiming length: UInt32? = nil) -> [UInt8] {
        let length = u32(length ?? UInt32(data.count))
        return join(u32(seconds), u32(0), length, length, data)
    }
}

private func withFile<R>(_ bytes: [UInt8], _ body: (URL) async throws -> R) async throws -> R {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("edge-\(UUID().uuidString)")
    try Data(bytes).write(to: url)
    defer { try? FileManager.default.removeItem(at: url) }
    return try await body(url)
}

private func packet(_ info: CaptureInfo = CaptureInfo(timestampNanoseconds: 0, captureLength: 4, originalLength: 4))
    -> CapturedPacket
{
    CapturedPacket(data: Data([1, 2, 3, 4]), info: info, linkType: .ethernet)
}

@Suite("Capture file edge cases")
struct CaptureFileEdgeCaseTests {
    @Test("A cut-off pcap record is not read as more packets")
    func truncatedPcap() async throws {
        // The bytes that are there look like records themselves.
        let bytes = Bytes.join(
            Bytes.pcapHeader, Bytes.record([1, 2, 3, 4]),
            Bytes.record([UInt8](repeating: 0, count: 64), claiming: 1000))
        let reader = try CaptureFileReader(data: Data(bytes))
        #expect(reader.parsedPackets.count == 1)
        #expect(try await readAll(reader).count == 1)

        let borrowed = try CaptureFileReader(data: Data(bytes))
        #expect(borrowed.forEachBorrowedPacket(maxCount: 64) { _ in } == 1)
        #expect(borrowed.forEachBorrowedPacket(maxCount: 64) { _ in } == 0)
    }

    @Test("A damaged pcapng block ends the source for good")
    func damagedPcapNG() async throws {
        let inner = Bytes.packet(ticks: 5, [9, 9, 9, 9])
        let bytes = Bytes.join(
            Bytes.section, Bytes.interface(), Bytes.packet(ticks: 1, [1, 2, 3, 4]),
            Bytes.u32(6), Bytes.u32(4096), inner)
        let reader = try CaptureFileReader(data: Data(bytes))
        #expect(try await readAll(reader).count == 1)
        #expect(reader.forEachBorrowedPacket { _ in } == 0)
    }

    @Test("Metadata can be read from a borrowed read while another thread asks for it")
    func metadataDuringBorrowedRead() async throws {
        let bytes = Bytes.join(
            Bytes.section, Bytes.interface(options: Bytes.option(2, Array("en0".utf8))),
            Bytes.packet(ticks: 1, [1, 2, 3, 4]))
        let reader = try CaptureFileReader(data: Data(bytes))
        let inBody = DispatchSemaphore(value: 0)
        let finished = await withCheckedContinuation { continuation in
            let done = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                reader.forEachBorrowedPacket { _ in
                    inBody.signal()
                    Thread.sleep(forTimeInterval: 0.2)
                    _ = reader.interfaceDescriptions
                }
                done.signal()
            }
            Thread.detachNewThread {
                inBody.wait()
                _ = reader.interfaceDescriptions
            }
            Thread.detachNewThread {
                continuation.resume(returning: done.wait(timeout: .now() + 10) == .success)
            }
        }
        #expect(finished)
    }

    @Test("if_tsoffset is added to every time of its interface")
    func timestampOffset() async throws {
        let statistics = Bytes.block(5, Bytes.join(Bytes.u32(0), Bytes.u32(0), Bytes.u32(2_000_000)))
        let bytes = Bytes.join(
            Bytes.section, Bytes.interface(options: Bytes.option(14, Bytes.u64(1_700_000_000))),
            Bytes.packet(ticks: 1_500_000, [1, 2, 3, 4]), statistics)
        let expected: Int64 = 1_700_000_001_500_000_000
        #expect(try CaptureFile.read(Data(bytes)).first?.info.timestampNanoseconds == expected)
        #expect(
            try CaptureFile.readPcapNGFullMetadata(Data(bytes)).interfaceStatistics.first?.timestampNanoseconds
                == 1_700_000_002_000_000_000)
        try await withFile(bytes) { url in
            let packets = try await readAll(PcapFileReader(url: url))
            #expect(packets.first?.info.timestampNanoseconds == expected)
        }
    }

    @Test("Extreme if_tsoffset values saturate")
    func extremeTimestampOffset() throws {
        for (offset, expected) in [(Int64.max, Int64.max), (.min, .min), (-1, -1_000_000_000)] {
            let option = Bytes.option(14, Bytes.u64(UInt64(bitPattern: offset)))
            let bytes = Bytes.join(
                Bytes.section, Bytes.interface(options: option), Bytes.packet(ticks: 0, [1, 2, 3, 4]))
            #expect(try CaptureFile.read(Data(bytes)).first?.info.timestampNanoseconds == expected)
        }
    }

    @Test("packetBatches takes any maximum")
    func unlimitedBatches() async throws {
        var bytes = Bytes.pcapHeader
        for second in 0..<20 { bytes += Bytes.record(seconds: UInt32(second), [1, 2, 3, 4]) }
        try await withFile(bytes) { url in
            for source in [try CaptureFileReader(contentsOf: url), try PcapFileReader(url: url)] as [any PacketSource] {
                // Leaving the loop hands what was read ahead back.
                for try await _ in source.packets() { break }
                var count = 0
                _ = try await source.forEachBorrowedPacket(maxCount: 1, state: &count) { _, count in count += 1 }
                for try await batch in source.packetBatches(maxCount: .max) { count += batch.count }
                #expect(count == 19)
            }
        }
    }

    @Test("The link type is the first interface's, whatever comes before it")
    func linkTypeAfterOtherBlock() throws {
        let names = Bytes.block(4, Bytes.u32(0))
        let bytes = Bytes.join(
            Bytes.section, names, Bytes.interface(link: 101), Bytes.packet(ticks: 1, [0x45, 0, 0, 0]))
        let reader = try CaptureFileReader(data: Data(bytes))
        #expect(reader.linkType == .raw)
        #expect(reader.parsedPackets.map(\.linkType) == [.raw])
    }

    @Test("More names than one record holds are split, not wrapped")
    func manyNames() throws {
        let names = (0..<6000).map { "host-\($0).example" }
        let last = PcapNGNameRecord.ipv4(IPv4Address(10, 0, 0, 2), names: ["second"])
        let data = CaptureFileWriter.encode(
            packets: [packet()], linkType: .ethernet,
            nameRecords: [.ipv4(IPv4Address(10, 0, 0, 1), names: names), last])
        let records = try CaptureFile.readPcapNGMetadata(data).nameRecords
        #expect(records.last == last)
        let read = records.dropLast().flatMap { record -> [String] in
            if case let .ipv4(address, names) = record, address == IPv4Address(10, 0, 0, 1) { return names }
            return []
        }
        #expect(read == names)
    }

    @Test("A comment that is too long is cut between characters")
    func longComment() throws {
        let text = "a" + String(repeating: "é", count: 40_000)
        let info = CaptureInfo(timestampNanoseconds: 0, captureLength: 4, originalLength: 4, comment: text)
        let data = CaptureFileWriter.encode(packets: [packet(info)], linkType: .ethernet)
        let comment = try #require(try CaptureFile.read(data).first?.info.comment)
        #expect(text.hasPrefix(comment))
        #expect(comment.utf8.count == 65_531)
    }

    @Test("Times after January 2038 are read as they were written")
    func after2038() async throws {
        let bytes = Bytes.join(Bytes.pcapHeader, Bytes.record(seconds: 3_000_000_000, [1, 2, 3, 4]))
        try await withFile(bytes) { url in
            for source in [try CaptureFileReader(contentsOf: url), try PcapFileReader(url: url)] as [any PacketSource] {
                #expect(try await readAll(source).map(\.info.timestampNanoseconds) == [3_000_000_000_000_000_000])
            }
        }
    }

    @Test("After close(), an iterator delivers only what it had read ahead")
    func closeWithReadAhead() async throws {
        var bytes = Bytes.pcapHeader
        for second in 0..<200 { bytes += Bytes.record(seconds: UInt32(second), [1, 2, 3, 4]) }
        try await withFile(bytes) { url in
            for source in [try CaptureFileReader(contentsOf: url), try PcapFileReader(url: url)]
                as [any ClosablePacketSource]
            {
                var iterator = source.packets().makeAsyncIterator()
                #expect(try await iterator.next() != nil)
                source.close()
                var rest = 0
                while try await iterator.next() != nil { rest += 1 }
                #expect(rest <= 63)
                #expect(try await readAll(source).isEmpty)
            }
        }
    }

    @Test("Obsolete Packet Blocks are read")
    func obsoletePacketBlock() async throws {
        let four = Bytes.u32(4)
        let head = Bytes.join(Bytes.u16(0), Bytes.u16(0xFFFF), Bytes.u32(0), Bytes.u32(7))
        let bytes = Bytes.join(
            Bytes.section, Bytes.interface(link: 101), Bytes.block(2, Bytes.join(head, four, four, [1, 2, 3, 4])))
        let packet = try #require(try CaptureFile.read(Data(bytes)).first)
        #expect(packet.data == Data([1, 2, 3, 4]))
        #expect(packet.info.interfaceID == 0)
        #expect(packet.info.timestampNanoseconds == 7_000)
        #expect(packet.linkType == .raw)
    }

    #if canImport(Darwin)
        @Test("PFSYNC has the number libpcap gives it")
        func pfsync() async throws {
            let type = LinkType(rawValue: 18)
            let data = CaptureFileWriter.encode(packets: [packet()], linkType: type, format: .pcap)
            #expect(data[20] == 246)
            #expect(try CaptureFileReader(data: data).linkType == type)
            try await withFile([UInt8](data)) { url in
                let reader = try PcapFileReader(url: url)
                #expect(reader.linkType == type)
            }
        }
    #endif

    @Test("Closing does not wait for a pipe's writer")
    func closeWhileReadingPipe() async throws {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("pipe-\(UUID().uuidString)").path
        #expect(mkfifo(path, 0o600) == 0)
        defer { try? FileManager.default.removeItem(atPath: path) }
        let writer = open(path, O_RDWR)
        _ = Bytes.pcapHeader.withUnsafeBytes { write(writer, $0.baseAddress!, $0.count) }
        let reader = try PcapFileReader(path: path)
        let task = Task { try await readAll(reader).count }
        try await Task.sleep(for: .milliseconds(100))
        let closed = await withCheckedContinuation { continuation in
            let done = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                reader.close()
                done.signal()
            }
            Thread.detachNewThread { continuation.resume(returning: done.wait(timeout: .now() + 5) == .success) }
        }
        #expect(closed)
        // Let the waiting read finish.
        let rest = Bytes.record([1, 2, 3, 4]) + [UInt8](repeating: 0, count: 8192)
        _ = rest.withUnsafeBytes { write(writer, $0.baseAddress!, $0.count) }
        _ = close(writer)
        _ = try? await task.value
    }

    @Test("The drop rate counts each dropped packet once")
    func dropRate() {
        #expect(CaptureStatistics(received: 100, dropped: 50, interfaceDropped: 0).dropRate == 0.5)
        #expect(CaptureStatistics(received: 0, dropped: 0, interfaceDropped: 0).dropRate == 0)
        #expect(CaptureStatistics(received: 1, dropped: 5, interfaceDropped: 0).dropRate == 1)
    }
}
