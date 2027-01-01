import Foundation
import Testing
@testable import SwiftPacket
import Dispatch
import SwiftPacketTestSupport

@Suite("Bounded parallel monitor")
struct ParallelPipelineTests {
    private static func frame(_ text: String, sequence: UInt32 = 1, id: UInt8 = 1, reverse: Bool = false) -> CapturedPacket {
        let ip = TCPFixtures.packet(seq: sequence, flags: 0x18, payload: Array(text.utf8), reverse: reverse)
        var data = Data(ProtocolFixtures.ethernetHeader) + ip.data
        data[14 + (reverse ? 19 : 15)] = id
        return CapturedPacket(data: data, info: .init(timestampNanoseconds: 123_456_000,
            captureLength: data.count, originalLength: data.count + 12), linkType: .ethernet)
    }

    private static let get = "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"
    private static func capture(_ packets: [CapturedPacket]) -> Data {
        CaptureFileWriter.encode(packets: packets, linkType: .ethernet, format: .pcap)
    }

    private final class Collector: @unchecked Sendable {
        private let lock = NSLock()
        private var indices: [Int] = []
        var values: [Int] { lock.withLock { indices } }
        func accept(_ output: [ParallelPipeline.Output<Int>], _ latency: UInt64) {
            lock.withLock { indices += output.map(\.index) }
        }
    }

    @Test("Reordered segments, ordered events and byte-identical output", arguments: [1, 2, 4, 8])
    func parity(workers: Int) async throws {
        let frames = (1...47).flatMap { id -> [CapturedPacket] in
            let bytes = Array(Self.get.utf8)
            return [0..<4, 11..<bytes.count, 4..<11].map { range in
                Self.frame(String(decoding: bytes[range], as: UTF8.self),
                           sequence: UInt32(1 + range.lowerBound), id: UInt8(id))
            }
        }
        let data = Self.capture(frames)
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        var config = ParallelPipeline.Configuration()
        config.workers = workers
        config.batchSize = 5
        config.inFlight = 2
        let collector = Collector()
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        let result = try await ParallelPipeline(configuration: config).run(
            source: CaptureFileReader(data: data), writer: writer, transform: { _ in 1 }, consume: collector.accept)
        writer.close()
        #expect(try Data(contentsOf: url) == data)
        #expect(collector.values == Array(stride(from: 2, to: frames.count, by: 3)))
        #expect(result.peakInFlight <= 2)
        #expect(result.peakQueuedBytes <= 2 * 5 * 100)
        #expect(result.packets == frames.count)
        #expect(result.flows.count == 47)
        #expect(result.flows.values.allSatisfy { $0.packets == 3 })
        #expect(result.workers.allSatisfy { $0.packets > 0 })
    }

    @Test("Native dispatch and borrowed next-ex agree, including EOF after an empty file",
          arguments: [true, false])
    func native(useDispatch: Bool) async throws {
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        var c = ParallelPipeline.Configuration()
        c.nativeDispatch = useDispatch
        c.batchSize = 3
        for count in [0, 1, 7, 12] {
            try Self.capture((0..<count).map { Self.frame(Self.get, id: UInt8($0 + 1)) }).write(to: url)
            let reader = try PcapFileReader(url: url)
            defer { reader.close() }
            let collector = Collector()
            let report = try await ParallelPipeline(configuration: c).run(
                source: reader, transform: { _ in 1 }, consume: collector.accept)
            #expect(report.packets == count)
            #expect(collector.values == Array(0..<count))
        }
    }

    @Test("Native capture drains a valid prefix before surfacing a damaged record")
    func damaged() async throws {
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        try Self.capture([Self.frame(Self.get), Self.frame(Self.get, id: 2)]).dropLast().write(to: url)
        let source = try PcapFileReader(url: url)
        defer { source.close() }
        let collector = Collector()
        await #expect(throws: PcapError.self) {
            _ = try await ParallelPipeline().run(source: source, transform: { _ in 1 }, consume: collector.accept)
        }
        #expect(collector.values == [0])
    }

    @Test("Both directions share a worker and EOF drains close-delimited bodies")
    func drain() async throws {
        let data = Self.capture([Self.frame(Self.get), Self.frame("HTTP/1.1 200 OK\r\n\r\nbody", reverse: true)])
        var config = ParallelPipeline.Configuration()
        config.batchSize = 1
        let collector = Collector()
        let report = try await ParallelPipeline(configuration: config).run(
            source: CaptureFileReader(data: data), transform: { _ in 1 }, consume: collector.accept)
        #expect(collector.values == [0, 2])
        #expect(report.flows.count == 1)
        #expect(report.workers.filter { $0.packets != 0 }.count == 1)
    }

    @Test("Bounded counters evict the least recently used flow")
    func limits() async throws {
        var c = ParallelPipeline.Configuration()
        c.workers = 1
        c.maximumFlows = 2
        let frames = [1, 2, 1, 3].map { Self.frame(Self.get, id: UInt8($0)) }
        let report = try await ParallelPipeline(configuration: c).run(
            source: CaptureFileReader(data: Self.capture(frames)), transform: { _ in 1 }, consume: { _, _ in })
        #expect(report.workers[0].flowEvictions == 1)
        #expect(report.flows.values.map(\.packets).sorted() == [1, 2])
        c.batchSize = 0
        #expect(throws: ParallelPipeline.Failure.invalidConfiguration) { try ParallelPipeline(configuration: c) }
    }

    @Test("Oversized input, closed writers and consumer errors propagate")
    func errors() async throws {
        let data = Self.capture([Self.frame(Self.get)])
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        writer.close()
        let pipeline = try ParallelPipeline()
        await #expect(throws: CaptureFileWriteError.closed) {
            _ = try await pipeline.run(source: CaptureFileReader(data: data), writer: writer,
                                       transform: { _ in 1 }, consume: { _, _ in })
        }
        var config = ParallelPipeline.Configuration()
        config.maximumBatchBytes = 1
        let limited = try ParallelPipeline(configuration: config)
        await #expect(throws: ParallelPipeline.Failure.batchTooLarge) {
            _ = try await limited.run(source: CaptureFileReader(data: data), transform: { _ in 1 }, consume: { _, _ in })
        }
        enum Stop: Error { case failed }
        await #expect(throws: Stop.failed) {
            _ = try await pipeline.run(source: CaptureFileReader(data: data), transform: { _ in 1 },
                                       consume: { _, _ in throw Stop.failed })
        }
    }

    @Test("All truncated prefixes use the same flow and checksums as generic decoding")
    func facts() {
        let tcp = Self.frame(Self.get).data
        let udp = Data(ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header
                       + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        let decoder = StackDecoder()
        var stack = DecodedStack(), scratch = DecodedStack()
        for data in [tcp, udp] {
            for length in 0...data.count {
                let packet = CapturedPacket(data: data.prefix(length),
                    info: .init(timestampNanoseconds: 0, captureLength: length, originalLength: data.count),
                    linkType: .ethernet)
                let facts = decoder.monitor(packet, into: &stack)
                #expect(facts.key == stack.connectionKey)
                #expect(facts.network == stack.isNetworkChecksumValid)
                #expect(facts.transport == stack.isTransportChecksumValid)
                if let key = facts.key {
                    let hash = packet.withBorrowedView { MonitorRoute.hash($0, scratch: &scratch) }
                    #expect(hash == key.monitorHash)
                }
            }
        }
    }
}

extension ParallelPipelineTests {
    /// A source with one borrowed packet followed by an idle interface. The
    /// buffer is overwritten immediately, before the next read can complete.
    private final class PausingSource: PacketSource {
        let linkType = LinkType.ethernet
        let reader: CaptureFileReader
        let collector: Collector
        private let lock = NSLock()
        private nonisolated(unsafe) var first = true
        init(_ collector: Collector) throws {
            self.collector = collector
            reader = try CaptureFileReader(data: ParallelPipelineTests.capture([]))
        }
        func packets() -> PacketSequence { reader.packets() }
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int, state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            let send = lock.withLock { let was = first; first = false; return was }
            if send {
                let packet = ParallelPipelineTests.frame(ParallelPipelineTests.get)
                var bytes = Array(packet.data)
                try bytes.withUnsafeMutableBufferPointer { buffer in
                    let view = BorrowedPacketView(buffer: UnsafeBufferPointer(buffer), info: packet.info, linkType: .ethernet)
                    try body(view, &state)
                    buffer.update(repeating: 0xEE)
                }
                return 1
            }
            for _ in 0..<200 {
                if !collector.values.isEmpty { return 0 }
                try await Task.sleep(nanoseconds: 5_000_000)
            }
            Issue.record("Delivery blocked behind idle source")
            return 0
        }
    }

    @Test("A short batch is delivered while the next source read waits")
    func idle() async throws {
        let collector = Collector()
        let source = try PausingSource(collector)
        let report = try await ParallelPipeline().run(source: source, transform: { _ in 1 }, consume: collector.accept)
        #expect(report.packets == 1)
        #expect(collector.values == [0])
    }

    @Test("Cancellation joins pending work and propagates to the caller")
    func cancellation() async throws {
        let source = try PausingSource(Collector())
        let job = Task {
            try await ParallelPipeline().run(source: source, transform: { _ in 1 }, consume: { _, _ in })
        }
        try await Task.sleep(nanoseconds: 10_000_000)
        job.cancel()
        await #expect(throws: CancellationError.self) { _ = try await job.value }
    }

    @Test("IPv6 prefixes contribute to worker selection in both directions")
    func prefixAffinity() {
        var scratch = DecodedStack()
        func route(_ prefix: UInt8, reverse: Bool) -> UInt64 {
            var bytes = Data(repeating: 0, count: 74)
            bytes[12] = 0x86
            bytes[13] = 0xdd
            bytes[14] = 0x60
            bytes[19] = 20
            bytes[20] = 6
            bytes[reverse ? 38 : 22] = prefix
            bytes[reverse ? 22 : 38] = 32
            let packet = CapturedPacket(data: bytes, info: Self.frame(Self.get).info, linkType: .ethernet)
            return MonitorRoute.hash(packet, scratch: &scratch)
        }
        let keys = (1...16).map { route(UInt8($0), reverse: false) }
        #expect(keys == (1...16).map { route(UInt8($0), reverse: true) })
        #expect(Set(keys.map { $0 % 4 }).count > 1)
    }

    /// The route by decoding everything, which the quick reading of addresses must match.
    private static func decodedRoute(_ packet: CapturedPacket) -> UInt64 {
        var stack = DecodedStack()
        StackDecoder(registry: .standard.selectingApplications(.none)).decode(packet, into: &stack)
        return stack.connectionKey?.monitorHash ?? 0
    }

    private static func ethernet(_ bytes: Data) -> CapturedPacket {
        CapturedPacket(data: bytes, info: .init(timestampNanoseconds: 0, captureLength: bytes.count, originalLength: bytes.count),
                       linkType: .ethernet)
    }

    private static func network(v6: Bool, proto: UInt8, _ payload: Data) -> Data {
        var bytes = Data(v6 ? [0x86, 0xdd, 0x60, 0, 0, 0, 0, UInt8(payload.count), proto, 64]
                            : [8, 0, 0x45, 0, 0, UInt8(20 + payload.count), 0, 1, 0, 0, 64, proto, 0, 0])
        bytes += v6 ? Data((1...32).map { UInt8($0) }) : Data([10, 0, 0, 7, 192, 168, 3, 9])
        return bytes + payload
    }

    private static func udp(_ source: UInt16, _ destination: UInt16, _ payload: Data) -> Data {
        var bytes = Data([UInt8(source >> 8), UInt8(source & 255), UInt8(destination >> 8), UInt8(destination & 255)])
        bytes += Data([0, UInt8(8 + payload.count), 0, 0])
        return bytes + payload
    }

    @Test("Reading addresses in place gives the route that decoding gives", arguments: [false, true])
    func quickRoute(_ v6: Bool) {
        let tags = [Data(), Data([0x81, 0, 0, 9]), Data([0x88, 0xa8, 0, 5, 0x81, 0, 0, 9]),
                    Data([0x88, 0xa8, 0, 5, 0x81, 0, 0, 9, 0x81, 0, 0, 3])]
        let macs = Data(repeating: 2, count: 12)
        let inner = Self.network(v6: false, proto: 17, Self.udp(1000, 2000, Data("inside".utf8)))
        var bodies = [Data([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]) + Data(repeating: 3, count: 20)]
        for proto in [1, 6, 58, 47, 132, 2] as [UInt8] {
            bodies.append(Self.network(v6: v6, proto: proto, Data(repeating: 0, count: 24)))
        }
        // Each tunnel with a packet between other hosts inside.
        let frame = Data(repeating: 4, count: 12) + inner
        let ip = inner.dropFirst(2)
        let tunnels: [(UInt16, Data)] = [
            (4789, Data([8, 0, 0, 0, 0, 0, 1, 0]) + frame), (6081, Data([0, 0, 0x65, 0x58, 0, 0, 1, 0]) + frame),
            (2152, Data([0x30, 0xff, 0, UInt8(ip.count), 0, 0, 0, 1]) + ip),
            (1701, Data([0, 2, 0, 1, 0, 1, 0xff, 3, 0, 0x21]) + ip),
        ]
        for (port, payload) in tunnels {
            bodies.append(Self.network(v6: v6, proto: 17, Self.udp(40_000, port, payload)))
            bodies.append(Self.network(v6: v6, proto: 17, Self.udp(port, 40_000, payload)))
        }
        for port in stride(from: 0, through: UInt16.max, by: 97) {
            bodies.append(Self.network(v6: v6, proto: 17, Self.udp(port, 40_000, Data("text".utf8))))
            bodies.append(Self.network(v6: v6, proto: 17, Self.udp(40_000, port, Data("text".utf8))))
        }
        var scratch = DecodedStack()
        for tag in tags {
            for body in bodies {
                let packet = Self.ethernet(macs + tag + body)
                #expect(MonitorRoute.hash(packet, scratch: &scratch) == Self.decodedRoute(packet), "\([UInt8](packet.data))")
            }
        }
        // The packets inside must have decided the route of the tunnels.
        let inside = Self.decodedRoute(Self.ethernet(macs + inner))
        for (port, payload) in tunnels {
            let packet = Self.ethernet(macs + Self.network(v6: v6, proto: 17, Self.udp(40_000, port, payload)))
            #expect(MonitorRoute.hash(packet, scratch: &scratch) == inside, "\(port)")
        }
    }

    @Test("All packets of DHCP have one route, whatever their addresses", arguments: [false, true])
    func dhcpRoute(_ v6: Bool) {
        let macs = Data(repeating: 2, count: 12)
        func route(_ source: UInt16, _ destination: UInt16, last: UInt8, isRaw: Bool = false) -> UInt64 {
            var body = Self.network(v6: v6, proto: 17, Self.udp(source, destination, Data("text".utf8)))
            body[v6 ? 25 : 21] = last
            var scratch = DecodedStack()
            guard isRaw else { return MonitorRoute.hash(Self.ethernet(macs + body), scratch: &scratch) }
            let ip = Data(body.dropFirst(2))
            return MonitorRoute.hash(CapturedPacket(
                data: ip, info: .init(timestampNanoseconds: 0, captureLength: ip.count, originalLength: ip.count),
                linkType: .raw), scratch: &scratch)
        }
        let routes = [
            route(68, 67, last: 0), route(67, 68, last: 9), route(67, 67, last: 77), route(67, 68, last: 3, isRaw: true),
        ]
        #expect(Set(routes).count == 1)
        #expect(route(68, 68, last: 1) != routes[0])
        #expect(route(68, 68, last: 1) == route(68, 68, last: 1, isRaw: true))
        #expect(route(67, 5000, last: 1) != route(67, 5000, last: 2))
    }

    @Test("A decoder of the caller may still unwrap any UDP port")
    func customTunnel() {
        var registry = DecoderRegistry.standard.selectingApplications(.none)
        registry.route(udpPort: 9999, to: .vxlan)
        let inner = Data(repeating: 4, count: 12) + Self.network(v6: false, proto: 6, Data(repeating: 0, count: 20))
        let outer = Self.network(v6: true, proto: 17, Self.udp(40_000, 9999, Data([8, 0, 0, 0, 0, 0, 1, 0]) + inner))
        var scratch = DecodedStack()
        let packet = Self.ethernet(Data(repeating: 2, count: 12) + outer)
        #expect(MonitorRoute.hash(packet, scratch: &scratch, fallback: StackDecoder(registry: registry))
            == Self.decodedRoute(Self.ethernet(inner)))
    }

    @Test("The queue grows with the workers unless it is set")
    func queueDefault() {
        var c = ParallelPipeline.Configuration()
        func depth(_ workers: Int) -> Int { c.workers = workers; return c.inFlight }
        #expect([1, 2, 4, 8, 64].map(depth) == [4, 4, 8, 16, 64])
        c.inFlight = 3
        #expect(depth(8) == 3)
    }

    @Test("Tagged Ethernet and raw IP use the same routing identity as plain Ethernet")
    func affinity() {
        let original = Self.frame(Self.get)
        let reverse = Self.frame(Self.get, reverse: true)
        let vlan = original.data.prefix(12) + Data([0x81, 0, 0, 9]) + original.data.dropFirst(12)
        let raw = original.data.dropFirst(14)
        var scratch = DecodedStack()
        let packets = [original, reverse, CapturedPacket(data: vlan, info: original.info, linkType: .ethernet),
                       CapturedPacket(data: raw, info: original.info, linkType: .raw)]
        let hashes = packets.map { packet in
            packet.withBorrowedView { MonitorRoute.hash($0, scratch: &scratch) }
        }
        #expect(Set(hashes).count == 1)
    }
}

extension ParallelPipelineTests {
    @Test("IPv4 and IPv6 fragments retain affinity across interleaved single-frame batches")
    func fragments() async throws {
        let data = FragmentBuilder.innerUDP
        let first = Array(data.prefix(16)), rest = Array(data.dropFirst(16))
        let packets = [
            FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: rest),
            FragmentBuilder.ipv6Fragment(offset: 0, more: true, payload: first),
            FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: first),
            FragmentBuilder.ipv6Fragment(offset: 16, more: false, payload: rest),
        ].map { bytes in
            CapturedPacket(data: bytes, info: .init(timestampNanoseconds: 123,
                captureLength: bytes.count, originalLength: bytes.count), linkType: .raw)
        }
        var c = ParallelPipeline.Configuration()
        c.batchSize = 1
        let input = CaptureFileWriter.encode(packets: packets, linkType: .raw, format: .pcap)
        let result = try await ParallelPipeline(configuration: c).run(source: CaptureFileReader(data: input),
            transform: { _ in 1 }, consume: { _, _ in })
        #expect(result.workers.reduce(0) { $0 + $1.datagrams } == 2)
        #expect(result.workers.reduce(0) { $0 + $1.innerLayers } == 6)
    }

    @Test("Backpressure limits a slow consumer without reordering or loss")
    func pressure() async throws {
        let packets = (1...128).map { Self.frame(Self.get, id: UInt8($0)) }
        let collector = Collector()
        var c = ParallelPipeline.Configuration()
        c.inFlight = 2
        c.batchSize = 4
        let result = try await ParallelPipeline(configuration: c).run(
            source: CaptureFileReader(data: Self.capture(packets)), transform: { _ in 1 }
        ) { batch, time in
            Thread.sleep(forTimeInterval: 0.001)
            collector.accept(batch, time)
        }
        #expect(result.peakInFlight == 2)
        #expect(result.blockedNanoseconds > 0)
        #expect(collector.values == Array(0..<128))
    }

    @Test("Mixed link types cannot be silently mislabeled in an archive")
    func links() async throws {
        let frame = Self.frame(Self.get)
        let writerURL = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: writerURL) }
        let writer = try CaptureFileWriter(url: writerURL, linkType: .raw)
        defer { writer.close() }
        await #expect(throws: ParallelPipeline.Failure.mixedLinkTypes) {
            _ = try await ParallelPipeline().run(source: CaptureFileReader(data: Self.capture([frame])),
                writer: writer, transform: { _ in 1 }, consume: { _, _ in })
        }
    }
}

extension ParallelPipelineTests {
    @Test("Sliced inputs, empty frames and multi-buffer writes survive worker handoff",
          arguments: [CaptureFileFormat.pcap, .pcapng])
    func slicedArchive(format: CaptureFileFormat) async throws {
        let empty = CapturedPacket(data: Data(), info: .init(timestampNanoseconds: 0,
            captureLength: 0, originalLength: 64), linkType: .ethernet)
        var frames = [empty]
        for i in 1...120 {
            frames.append(Self.frame(String(repeating: "x", count: 12_000), id: UInt8(i)))
            if i.isMultiple(of: 7) { frames.append(empty) }
        }
        let encoded = CaptureFileWriter.encode(packets: frames, linkType: .ethernet, format: format)
        let sliced = (Data(repeating: 0, count: 17) + encoded).dropFirst(17)
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format)
        var c = ParallelPipeline.Configuration()
        c.workers = 6
        c.batchSize = 17
        let report = try await ParallelPipeline(configuration: c).run(
            source: CaptureFileReader(data: sliced), writer: writer,
            transform: { _ in 1 }, consume: { _, _ in })
        writer.close()
        #expect(report.packets == frames.count)
        #expect(report.bytes == frames.reduce(0) { $0 + $1.data.count })
        #expect(try Data(contentsOf: url) == encoded)
    }

    @Test("Repeated runs return the same retained flow totals across worker counts",
          arguments: [6, 8])
    func repeatSnapshot(workers: Int) async throws {
        let frames = (0..<4099).map { Self.frame("", id: UInt8(1 + $0 % 197)) }
        let data = Self.capture(frames)
        var c = ParallelPipeline.Configuration()
        c.workers = workers
        c.batchSize = 257
        let pipeline = try ParallelPipeline(configuration: c)
        for _ in 0..<3 {
            let report = try await pipeline.run(source: CaptureFileReader(data: data),
                transform: { _ in 1 }, consume: { _, _ in })
            #expect(report.flows.count == 197)
            #expect(report.flows.values.reduce(0) { $0 + $1.packets } == frames.count)
            #expect(report.flows.values.reduce(0) { $0 + $1.bytes } == report.bytes)
            #expect(report.flows.values.filter { $0.packets == 21 }.count == 159)
        }
    }
}

extension ParallelPipelineTests {
    @Test("Classic archive batches match serial re-encoding including conversion and malformed records",
          arguments: ["bigEndian", "convert", "nanoseconds", "fraction", "shortLength", "truncated", "empty"])
    func classicArchive(_ mode: String) async throws {
        let frames = (0..<19).map { Self.frame(Self.get, id: UInt8($0 + 1)) }
        let precision: TimestampPrecision = mode == "nanoseconds" ? .nanosecond : .microsecond
        var bytes = CaptureFileWriter.encode(packets: frames, linkType: .ethernet, format: .pcap,
            timestampPrecision: mode == "convert" ? .nanosecond : precision)
        let stride = 16 + frames[0].data.count
        let middle = 24 + 7 * stride
        switch mode {
        case "bigEndian":
            for range in [0..<4, 4..<6, 6..<8, 8..<12, 12..<16, 16..<20, 20..<24] {
                bytes[range].reverse()
            }
            for i in frames.indices {
                for field in 0..<4 {
                    let start = 24 + i * stride + field * 4
                    bytes[start..<(start + 4)].reverse()
                }
            }
        case "fraction": bytes[(middle + 4)..<(middle + 8)] = Data(repeating: 255, count: 4)
        case "shortLength": bytes[(middle + 12)..<(middle + 16)] = Data(repeating: 0, count: 4)
        case "truncated": bytes.removeLast(3)
        case "empty": bytes = bytes.prefix(24)
        default: break
        }
        let expected = try CaptureFileReader(data: bytes).parsedPackets
        let canonical = CaptureFileWriter.encode(packets: expected, linkType: .ethernet, format: .pcap,
                                                 timestampPrecision: precision)
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, timestampPrecision: precision)
        var c = ParallelPipeline.Configuration()
        c.batchSize = 5
        let report = try await ParallelPipeline(configuration: c).run(source: CaptureFileReader(data: bytes),
            writer: writer, transform: { _ in 1 }, consume: { _, _ in })
        writer.close()
        #expect(report.packets == expected.count)
        #expect(report.flows.count == expected.count)
        #expect(try Data(contentsOf: url) == canonical)
    }

    @Test("Byte limit archives only the admitted prefix of a classic batch")
    func classicPrefix() async throws {
        let first = Self.frame(Self.get)
        let bytes = Self.capture([first, Self.frame(Self.get, id: 2)])
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        var c = ParallelPipeline.Configuration()
        c.maximumBatchBytes = first.data.count
        let pipeline = try ParallelPipeline(configuration: c)
        await #expect(throws: ParallelPipeline.Failure.batchTooLarge) {
            _ = try await pipeline.run(source: CaptureFileReader(data: bytes), writer: writer,
                transform: { _ in 1 }, consume: { _, _ in })
        }
        writer.close()
        #expect(try Data(contentsOf: url) == Self.capture([first]))
    }
}

extension ParallelPipelineTests {
    @Test("A buffered prefix, direct archive batches and a buffered tail stay in order")
    func archiveBoundaries() async throws {
        let frames = (1...65).map { Self.frame(String(repeating: "A", count: 12_000), id: UInt8($0)) }
        let prefix = Self.frame(Self.get, id: 70)
        let suffix = Self.frame(Self.get, id: 71)
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        try writer.write(prefix)
        var c = ParallelPipeline.Configuration()
        c.batchSize = 32
        c.drainStreams = false
        let report = try await ParallelPipeline(configuration: c).run(
            source: CaptureFileReader(data: Self.capture(frames)), writer: writer,
            transform: { _ in 1 }, consume: { _, _ in })
        #expect(report.batches == 3)
        #expect(report.flows.count == frames.count)
        #expect(report.workers.count == c.workers)
        #expect(report.packets == frames.count)
        try writer.write(suffix)
        try writer.flush()
        writer.close()
        #expect(try Data(contentsOf: url) == Self.capture([prefix] + frames + [suffix]))
    }

    @Test("Cancellation waits for synchronization of the admitted archive prefix")
    func cancelArchive() async throws {
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        defer { writer.close() }
        let source = try PausingSource(Collector())
        let collector = Collector()
        let job = Task {
            try await ParallelPipeline().run(source: source, writer: writer,
                transform: { _ in 1 }, consume: collector.accept)
        }
        for _ in 0..<100 where collector.values.isEmpty {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        job.cancel()
        await #expect(throws: CancellationError.self) { _ = try await job.value }
        #expect(try Data(contentsOf: url) == Self.capture([Self.frame(Self.get)]))
    }
}

extension ParallelPipelineTests {
    @Test("Changing from an iterator to parallel replay preserves the unread prefix")
    func resumeIterator() async throws {
        let frames = (1...180).map { Self.frame(Self.get, id: UInt8($0)) }
        let reader = try CaptureFileReader(data: Self.capture(frames))
        func consumeOne() async throws {
            var iterator = reader.packets().makeAsyncIterator()
            let first = try await iterator.next()
            #expect(first?.data == frames[0].data)
        }
        try await consumeOne()
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        var c = ParallelPipeline.Configuration()
        c.batchSize = 11
        let collector = Collector()
        let report = try await ParallelPipeline(configuration: c).run(source: reader, writer: writer,
            transform: { _ in 1 }, consume: collector.accept)
        writer.close()
        #expect(report.packets == frames.count - 1)
        #expect(collector.values == Array(0..<(frames.count - 1)))
        #expect(try Data(contentsOf: url) == Self.capture(Array(frames.dropFirst())))
    }
}

extension ParallelPipelineTests {
    private final class Segments: @unchecked Sendable {
        private let lock = NSLock()
        private var list: [ContinuousArchive.Segment] = []
        func record(_ segment: ContinuousArchive.Segment) { lock.withLock { list.append(segment) } }
        var ordered: [ContinuousArchive.Segment] { lock.withLock { list.sorted { $0.index < $1.index } } }
    }

    @Test("Continuous archives preserve every byte across runs, destinations and write barriers",
          arguments: [0, 1, 16], [false, true])
    func rotated(ahead: Int, reserve: Bool) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let dirs = ["left", "right"].map { root.appendingPathComponent($0, isDirectory: true) }
        for dir in dirs { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }
        let log = Segments()
        let frames = (1...47).map { Self.frame(Self.get, id: UInt8($0)) }
        let archive = try ContinuousArchive(directories: dirs, linkType: .ethernet,
            targetBytes: (frames[0].data.count + 16) * 6, preallocate: reserve,
            writeAheadBatches: ahead, prepareNext: ahead > 0, didClose: log.record)
        var c = ParallelPipeline.Configuration()
        c.batchSize = 3
        c.inFlight = 2
        let pipeline = try ParallelPipeline(configuration: c)
        let profiler = QueueProfiler()
        let start = DispatchTime.now().uptimeNanoseconds
        var busy = Array(repeating: UInt64(0), count: c.workers)
        var stalls: UInt64 = 0
        for part in [0..<7, 7..<7, 7..<24, 24..<47] {
            let input = Self.capture(Array(frames[part]))
            let report = try await pipeline.run(source: CaptureFileReader(data: input), continuous: archive,
                profiler: profiler, transform: { _ in 1 }, consume: { _, _ in })
            for (i, worker) in report.workers.enumerated() { busy[i] += worker.analysisNanoseconds }
            stalls += report.archiveStallNs
            #expect(report.packets == part.count)
        }
        let stats = try archive.finish()
        let elapsed = DispatchTime.now().uptimeNanoseconds - start
        let trace = try profiler.snapshot(start: start, elapsed: elapsed, workers: c.workers)
        #expect(trace.workerBusy == busy)
        #expect(trace.windows.reduce(0) { $0 + $1.ns } == elapsed)
        #expect(trace.windows.reduce(0) { $0 + $1.receipt } == stalls)
        #expect(trace.windows.reduce(0) { $0 + $1.packets } == frames.count)
        for w in trace.windows {
            let empty = w.emptyAdmission + w.emptyCap + w.emptyDrain + w.emptyOther
            #expect(empty + w.busy + w.ready == w.ns * UInt64(c.workers))
            #expect(w.emptyReceipt <= w.emptyCap + w.emptyDrain)
            #expect(w.archiveEmpty + w.archiveActive <= w.ns)
            #expect(w.workerQueuePeak <= c.inFlight)
        }
        let parts = log.ordered
        #expect(parts.count > 2)
        let remaining = try dirs.flatMap { try FileManager.default.contentsOfDirectory(atPath: $0.path) }
        #expect(remaining.count == parts.count)
        #expect(stats.segments == parts.count)
        #expect(stats.syncs == parts.count)
        #expect(stats.packets == frames.count)
        #expect(stats.bytes == parts.reduce(0) { $0 + $1.bytes })
        #expect(stats.batches == 17)
        #expect(stats.writes >= stats.segments)
        var combined = Self.capture([])
        for (i, part) in parts.enumerated() {
            #expect(part.index == i)
            #expect(part.url.deletingLastPathComponent().path == dirs[i % 2].path)
            let data = try Data(contentsOf: part.url)
            #expect(UInt64(data.count) == part.bytes)
            #expect(data.prefix(24) == combined.prefix(24))
            combined.append(data.dropFirst(24))
        }
        #expect(combined == Self.capture(frames))
        #expect(throws: ContinuousArchive.Failure.finished) { try archive.finish() }
        await #expect(throws: ContinuousArchive.Failure.finished) {
            _ = try await pipeline.run(source: CaptureFileReader(data: Self.capture([])), continuous: archive,
                transform: { _ in 1 }, consume: { _, _ in })
        }
    }
}

extension ParallelPipelineTests {
    @Test("Exclusive creation preserves existing files and reservation does not pad the archive")
    func storageAccounting() throws {
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, exclusive: true)
        #expect(throws: (any Error).self) {
            try CaptureFileWriter(url: url, linkType: .ethernet, exclusive: true)
        }
        let reserved = try writer.reserveStorage(bytes: 4 << 20)
        #expect(reserved >= 0)
        #expect(try writer.reserveStorage(bytes: 4 << 20) == reserved)
        let frames = [Self.frame(Self.get), Self.frame("abc")]
        for packet in frames {
            try writer.write(packet)
            try writer.flush()
        }
        writer.close()
        let stats = writer.storageStats
        #expect(stats.bytes == UInt64(Self.capture(frames).count))
        #expect(stats.writes >= 3)
        #expect(stats.syncs == 2)
        #expect(try Data(contentsOf: url) == Self.capture(frames))
        #expect(throws: CaptureFileWriteError.closed) { try writer.reserveStorage(bytes: 1024) }
    }

    @Test("A deferred archive failure is reported when the stream finishes")
    func deferredFailure() async throws {
        let nonexistent = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let archive = try ContinuousArchive(directories: [nonexistent], linkType: .ethernet,
                                            writeAheadBatches: 4)
        let report = try await ParallelPipeline().run(source: CaptureFileReader(data: Self.capture([Self.frame(Self.get)])),
            continuous: archive, transform: { _ in 1 }, consume: { _, _ in })
        #expect(report.packets == 1)
        #expect(throws: (any Error).self) { try archive.finish() }
    }

    @Test("Final synchronization joins the healthy lane even when another callback fails")
    func failedSeal() async throws {
        enum Stop: Error { case requested }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = Segments()
        let archive = try ContinuousArchive(directories: [dir, dir], linkType: .ethernet, targetBytes: 1) { segment in
            if segment.index == 0 { throw Stop.requested }
            log.record(segment)
        }
        var c = ParallelPipeline.Configuration()
        c.batchSize = 1
        let frames = [Self.frame(Self.get), Self.frame(Self.get, id: 2)]
        _ = try await ParallelPipeline(configuration: c).run(source: CaptureFileReader(data: Self.capture(frames)),
            continuous: archive, transform: { _ in 1 }, consume: { _, _ in })
        #expect(throws: Stop.requested) { try archive.finish() }
        let segment = try #require(log.ordered.first)
        #expect(segment.index == 1)
        #expect(try Data(contentsOf: segment.url) == Self.capture([frames[1]]))
    }

    @Test("Invalid continuous configurations and conflicting archive ownership are rejected")
    func archiveOwnership() async throws {
        let dir = FileManager.default.temporaryDirectory
        #expect(throws: ContinuousArchive.Failure.invalidConfiguration) {
            try ContinuousArchive(directories: [], linkType: .ethernet)
        }
        #expect(throws: ContinuousArchive.Failure.invalidConfiguration) {
            try ContinuousArchive(directories: [dir], linkType: .ethernet, writeAheadBatches: 257)
        }
        let archive = try ContinuousArchive(directories: [dir], linkType: .ethernet)
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet)
        defer { writer.close() }
        await #expect(throws: ParallelPipeline.Failure.invalidConfiguration) {
            _ = try await ParallelPipeline().run(source: CaptureFileReader(data: Self.capture([])), writer: writer,
                continuous: archive, transform: { _ in 1 }, consume: { _, _ in })
        }
        #expect(try archive.finish().segments == 0)
    }
}

extension ParallelPipelineTests {
    @Test("An active run rejects premature finish and preserves admitted data on cancellation")
    func activeArchive() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let log = Segments()
        let archive = try ContinuousArchive(directories: [root], linkType: .ethernet,
                                            writeAheadBatches: 4, didClose: log.record)
        let source = try PausingSource(Collector())
        let received = Collector()
        let task = Task {
            try await ParallelPipeline().run(source: source, continuous: archive,
                transform: { _ in 1 }, consume: received.accept)
        }
        for _ in 0..<150 where received.values.isEmpty {
            try await Task.sleep(nanoseconds: 2_000_000)
        }
        #expect(received.values == [0])
        #expect(throws: ContinuousArchive.Failure.busy) { try archive.finish() }
        task.cancel()
        await #expect(throws: CancellationError.self) { _ = try await task.value }
        let stats = try archive.finish()
        #expect(stats.packets == 1)
        let segment = try #require(log.ordered.first)
        #expect(try Data(contentsOf: segment.url) == Self.capture([Self.frame(Self.get)]))
    }
}

extension ParallelPipelineTests {
    @Test("Grouped writes and sliding credits preserve mixed records, tails and segment order",
          arguments: [1, 2, 4, 16], [false, true])
    func scheduledArchive(group: Int, sliding: Bool) async throws {
        let dir = TestFiles.temporaryURL("dir")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = Segments()
        let archive = try ContinuousArchive(directories: [dir, dir], linkType: .ethernet,
            targetBytes: 260_000, writeAheadBatches: group - 1, coalesceBatches: group,
            slidingWindow: sliding, didClose: log.record)
        var c = ParallelPipeline.Configuration()
        c.workers = 3
        c.batchSize = 1
        c.inFlight = 1
        let pipeline = try ParallelPipeline(configuration: c)
        var expected = Self.capture([])
        for pass in 0..<5 {
            let frames = (1...23).map { i in
                Self.frame(String(repeating: "a", count: i * 902), id: UInt8(i + pass * 23))
            }
            var bytes = Self.capture(frames)
            // Interleave a record requiring canonical length correction.
            let offset = 24 + frames.prefix(5).reduce(0) { $0 + 16 + $1.data.count }
            bytes[(offset + 12)..<(offset + 16)] = Data(repeating: 0, count: 4)
            let normalized = try CaptureFileReader(data: bytes).parsedPackets
            expected.append(Self.capture(normalized).dropFirst(24))
            let report = try await pipeline.run(source: CaptureFileReader(data: bytes),
                continuous: archive, transform: { _ in 0 }, consume: { _, _ in })
            #expect(report.archiveStallNs <= report.retireNs)
            #expect(report.bytes == frames.reduce(0) { $0 + $1.data.count })
        }
        let stats = try archive.finish()
        #expect(stats.packets == 115)
        #expect(stats.batches == 115)
        #expect(stats.segments > 2)
        var combined = Self.capture([])
        for part in log.ordered {
            let data = try Data(contentsOf: part.url)
            #expect(UInt64(data.count) == part.bytes)
            combined.append(data.dropFirst(24))
        }
        #expect(combined == expected)
    }

    @Test("Sliding write-ahead reports deferred failures and rejects impossible groups")
    func slidingErrors() async throws {
        let missing = TestFiles.temporaryURL("dir")
        for n in [0, 5, 17] {
            #expect(throws: ContinuousArchive.Failure.invalidConfiguration) {
                try ContinuousArchive(directories: [missing], linkType: .ethernet,
                    writeAheadBatches: 3, coalesceBatches: n, slidingWindow: true)
            }
        }
        let archive = try ContinuousArchive(directories: [missing], linkType: .ethernet,
            writeAheadBatches: 1, coalesceBatches: 2, slidingWindow: true)
        var c = ParallelPipeline.Configuration()
        c.batchSize = 1
        c.inFlight = 1
        let input = Self.capture([Self.frame(Self.get), Self.frame(Self.get, id: 2)])
        await #expect(throws: (any Error).self) {
            _ = try await ParallelPipeline(configuration: c).run(source: CaptureFileReader(data: input),
                continuous: archive, transform: { _ in 1 }, consume: { _, _ in })
        }
        #expect(throws: (any Error).self) { try archive.finish() }
    }
}

#if canImport(Darwin)
extension ParallelPipelineTests {
    @Test("Uncached output matches raw classic input for grouped and individual writes", arguments: [1, 4, 16])
    func uncachedArchive(group: Int) async throws {
        let dir = TestFiles.temporaryURL("dir")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let frames = (0..<71).map {
            Self.frame(String(repeating: "Z", count: 12_000 + $0), id: UInt8($0 + 1))
        }
        let input = Self.capture(frames)
        let log = Segments()
        let archive = try ContinuousArchive(directories: [dir], linkType: .ethernet, targetBytes: 410_000,
            writeAheadBatches: 16, prepareNext: true, coalesceBatches: group, slidingWindow: true,
            uncached: true, didClose: log.record)
        var c = ParallelPipeline.Configuration()
        c.workers = 1
        c.batchSize = 2
        let result = try await ParallelPipeline(configuration: c).run(source: CaptureFileReader(data: input),
            continuous: archive, transform: { _ in 0 }, consume: { _, _ in })
        let stats = try archive.finish()
        #expect(result.workers.count == 1 && result.workers[0].packets == frames.count)
        #expect(result.flows.count == frames.count)
        #expect(stats.segments == 3)
        var combined = Self.capture([])
        for segment in log.ordered {
            combined.append(try Data(contentsOf: segment.url).dropFirst(24))
        }
        #expect(combined == input)
    }
}
#endif

extension ParallelPipelineTests {
    @Test("Queue profiler integrates exact overlaps, partial windows and retroactive receipts")
    func queueWindows() throws {
        let p = QueueProfiler()
        p.record(.admission, at: 10)
        p.record(.submit(0), at: 11)
        p.record(.archiveSubmit, at: 12)
        p.record(.start(0), at: 13)
        p.record(.cap, at: 14)
        p.record(.archiveStart, at: 15)
        p.record(.submit(0), at: 16)
        p.record(.end(0), at: 18)
        p.record(.start(0), at: 19)
        p.record(.end(0), at: 22)
        p.record(.archiveEnd, at: 24)
        p.record(.receipt, at: 18)
        p.record(.received, at: 24)
        let trace = try p.snapshot(start: 10, elapsed: 15, workers: 2, interval: 10)
        #expect(trace.workerBusy == [8, 0])
        #expect(trace.workerReady == [3, 0])
        #expect(trace.workerQueued == [5, 0])
        let a = trace.windows[0], b = trace.windows[1]
        #expect(a.emptyAdmission == 5)
        #expect(a.emptyCap == 6)
        #expect(a.archiveQueued == 3)
        #expect(a.archiveEmpty == 2)
        #expect(a.archiveActive == 5)
        #expect(a.emptyReceipt == 2)
        #expect(b.ns == 5)
        #expect(b.emptyReceipt == 6)
        #expect(b.receipt == 4)
        #expect(b.archiveEmpty == 1)
    }

    @Test("Incomplete and over-limit traces fail explicitly")
    func invalidTrace() {
        let p = QueueProfiler(maxEvents: 1)
        p.record(.submit(0), at: 1)
        #expect(throws: QueueProfiler.Failure.inconsistentTrace) {
            try p.snapshot(start: 0, elapsed: 5, workers: 1)
        }
        p.record(.start(0), at: 2)
        #expect(throws: QueueProfiler.Failure.overflow) {
            try p.snapshot(start: 0, elapsed: 5, workers: 1)
        }
    }
}
