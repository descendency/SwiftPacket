import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

// MARK: - Fixtures

private enum Flows {
    static let second: Int64 = 1_000_000_000
    /// 2009-02-13T23:31:30Z: far enough back that wall-clock timing would
    /// call every stream idle.
    static let epoch: Int64 = 1_234_567_890 * second

    static func ends(_ index: Int) -> ReassemblyCorpus.Endpoints {
        ReassemblyCorpus.Endpoints(
            clientIP: [10, UInt8((index >> 16) & 0xFF), UInt8((index >> 8) & 0xFF), UInt8(index & 0xFF)],
            serverIP: [192, 0, 2, 1], clientPort: UInt16(1024 + index % 60_000), serverPort: 80)
    }

    /// Bare IPv4/TCP bytes for flow `index`.
    static func bytes(
        _ index: Int, toServer: Bool = true, seq: UInt32 = 1000, flags: UInt16 = 0x18,
        payload: [UInt8] = Array("data".utf8)
    ) -> Data {
        ReassemblyCorpus.tcpBytes(ends(index), toServer: toServer, seq: seq, flags: flags, payload: payload)
    }

    static func captured(_ bytes: Data, at nanoseconds: Int64) -> CapturedPacket {
        CapturedPacket(
            data: bytes,
            info: CaptureInfo(timestampNanoseconds: nanoseconds, captureLength: bytes.count, originalLength: bytes.count),
            linkType: .raw)
    }

    /// A packet decoded from a capture record stamped `nanoseconds`.
    static func packet(_ bytes: Data, at nanoseconds: Int64) -> Packet {
        captured(bytes, at: nanoseconds).decoded(using: .standard)
    }

    /// A packet with no capture metadata.
    static func raw(_ bytes: Data) -> Packet {
        Packet.decode(bytes, startingAt: .ipv4, using: .standard)
    }

    static func key(_ index: Int, toServer: Bool = true) -> TCPStreamKey {
        let packet = raw(bytes(index, toServer: toServer))
        return TCPStreamKey(network: packet.networkFlow!, transport: packet.transportFlow!)
    }
}

// MARK: - Packet time

@Suite("Reassembly — packet time drives timeouts")
struct ReassemblyPacketTimeTests {

    @Test("replaying a years-old capture ages streams and fragments by capture time with no now: passed")
    func replayOldCapture() async throws {
        // Write a real pcap stamped in 2009, then read it back.
        let url = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .raw)
        let s = Flows.second
        let frames: [(Data, Int64)] = [
            (Flows.bytes(1), Flows.epoch),  // stream A
            (Flows.bytes(2), Flows.epoch + 50 * s),  // stream B
            (FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: [UInt8](repeating: 1, count: 16), id: 1),
             Flows.epoch + 60 * s),  // datagram X
            (FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: [UInt8](repeating: 2, count: 16), id: 2),
             Flows.epoch + 80 * s),  // datagram Y
            (Flows.bytes(2, seq: 1004), Flows.epoch + 100 * s),  // stream B again
        ]
        for (bytes, time) in frames { try writer.write(Flows.captured(bytes, at: time)) }
        writer.close()
        let replay = try CaptureFileReader(contentsOf: url).parsedPackets
        #expect(replay.count == frames.count)
        #expect(replay.first?.info.timestampNanoseconds == Flows.epoch)

        let tcp = TCPReassembler()
        let http = HTTPStreamAssembler()
        let connections = TCPConnectionAssembler()
        let defragmenter = IPDefragmenter()
        var defragEngine = IPDefragmenter.Engine()
        for captured in replay {
            let packet = captured.decoded(using: .standard)
            _ = await tcp.process(packet)
            _ = await http.process(packet)
            _ = await connections.process(packet)
            _ = await defragmenter.process(packet)
            _ = defragEngine.process(captured)
        }

        // At capture time t0+100 s: A (t0) is idle past the 60 s timeout, B
        // (t0+100 s) is not. With wall-clock defaults both would be idle.
        let flushed = await tcp.flush()
        #expect(flushed.count == 1)
        #expect(flushed.first?.stream == Flows.key(1))
        #expect(flushed.first?.isEnd == true)
        #expect(await tcp.streamCount == 1)

        _ = await http.flush()
        #expect(await http.trackedStreamCount == 1)

        _ = await connections.flush()
        #expect(await connections.streamCount == 1)

        // Fragments: X (t0+60 s) is older than 30 s at t0+100 s, Y (t0+80 s)
        // is not; eviction happened on the last packet.
        #expect(await defragmenter.pendingCount == 1)
        #expect(defragEngine.pendingCount == 1)
    }

    @Test("an explicit time wins over the packet's timestamp")
    func explicitWins() {
        var engine = TCPReassembler.Engine()
        let s = Flows.second
        _ = engine.process(Flows.packet(Flows.bytes(1), at: Flows.epoch), nowNanoseconds: Flows.epoch + 1000 * s)
        // Idle relative to the packet's own stamp, not to the explicit time.
        #expect(engine.flush(nowNanoseconds: Flows.epoch + 1030 * s).isEmpty)
        #expect(engine.streamCount == 1)
        #expect(engine.flush(nowNanoseconds: Flows.epoch + 1061 * s).first?.isEnd == true)
        #expect(engine.streamCount == 0)
    }

    @Test("flush and close with no time use the latest packet time")
    func flushUsesLatestPacketTime() {
        var engine = TCPReassembler.Engine()
        let s = Flows.second
        _ = engine.process(Flows.packet(Flows.bytes(1), at: Flows.epoch))
        _ = engine.process(Flows.packet(Flows.bytes(2), at: Flows.epoch + 61 * s))
        let flushed = engine.flush()
        #expect(flushed.map(\.stream) == [Flows.key(1)])
        #expect(engine.streamCount == 1)
        // A packet with no metadata reuses the latest packet time too.
        _ = engine.process(Flows.raw(Flows.bytes(3)))
        #expect(engine.flush().isEmpty)
        #expect(engine.streamCount == 2)
    }

    @Test("time going backwards neither underflows nor evicts everything")
    func backwardsTime() {
        var engine = TCPReassembler.Engine()
        let s = Flows.second
        _ = engine.process(Flows.packet(Flows.bytes(1), at: Flows.epoch))
        _ = engine.process(Flows.packet(Flows.bytes(2), at: Flows.epoch + 30 * s))
        // Merged-capture stragglers: much earlier, and the most negative stamp.
        _ = engine.process(Flows.packet(Flows.bytes(3), at: Flows.epoch - 10_000 * s))
        _ = engine.process(Flows.packet(Flows.bytes(4), at: .min))
        // The clock stays at t0+30 s; the stragglers count as active then.
        #expect(engine.flush().isEmpty)
        #expect(engine.streamCount == 4)
        // At t0+80 s only stream 1 (t0) is past the timeout.
        let flushed = engine.flush(nowNanoseconds: Flows.epoch + 80 * s)
        #expect(flushed.map(\.stream) == [Flows.key(1)])
        #expect(engine.streamCount == 3)
        // An explicit earlier time cannot rewind the clock either.
        #expect(engine.flush(nowNanoseconds: Flows.epoch).isEmpty)
        #expect(engine.streamCount == 3)
    }

    @Test("wall-clock time is used only until the first timestamp, then rebased")
    func wallClockThenPacketTime() {
        var engine = TCPReassembler.Engine()
        let s = Flows.second
        // No metadata, no explicit time: the wall clock (provisional).
        _ = engine.process(Flows.raw(Flows.bytes(1)))
        #expect(engine.flush().isEmpty)
        // The first real timestamp (2009) replaces the provisional clock and
        // re-stamps stream 1, so it is aged by capture time from here on.
        _ = engine.process(Flows.packet(Flows.bytes(2), at: Flows.epoch))
        #expect(engine.flush().isEmpty)
        #expect(engine.streamCount == 2)
        _ = engine.process(Flows.packet(Flows.bytes(2, seq: 1004), at: Flows.epoch + 61 * s))
        let flushed = engine.flush()
        #expect(flushed.map(\.stream) == [Flows.key(1)])
        #expect(engine.streamCount == 1)
    }

    @Test("the actor API keeps now: Date and adds nowNanoseconds")
    func actorTimeForms() async {
        let reassembler = TCPReassembler()
        let t0 = Date(timeIntervalSince1970: 1_234_567_890)
        _ = await reassembler.process(Flows.raw(Flows.bytes(1)), now: t0)
        _ = await reassembler.process(Flows.raw(Flows.bytes(2)), nowNanoseconds: Flows.epoch + 10 * Flows.second)
        #expect(await reassembler.flush(now: t0.addingTimeInterval(65)).map(\.stream) == [Flows.key(1)])
        #expect(await reassembler.flush(nowNanoseconds: Flows.epoch + 71 * Flows.second).map(\.stream) == [Flows.key(2)])
        #expect(await reassembler.streamCount == 0)
    }

    @Test("a reassembled Packet carries the completing fragment's capture time")
    func reassembledPacketMetadata() {
        let inner = FragmentBuilder.innerUDP
        let first = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(inner[0..<16]))
        let second = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(inner[16...]))
        var engine = IPDefragmenter.Engine()
        _ = engine.process(Flows.packet(first, at: Flows.epoch))
        let result = engine.process(Flows.packet(second, at: Flows.epoch + 5))
        let packet = result.packet
        #expect(packet?.timestampNanoseconds == Flows.epoch + 5)
        #expect(packet?.linkType == .raw)
        #expect(packet?.captureInfo?.captureLength == packet?.data.count)
        #expect(packet?.layer(DNS.self)?.questions.first?.name == "example.com")
    }
}

// MARK: - Bounded eviction

@Suite("Reassembly — bounded-cost eviction at the table caps")
struct ReassemblyEvictionTests {

    /// Feeds `flows` one-segment flows (1 ms apart) through a TCP engine
    /// capped at `cap` and returns the elapsed time.
    static func timeFlows(_ flows: Int, cap: Int) -> Duration {
        var engine = TCPReassembler.Engine(configuration: .init(maximumStreams: cap))
        let packets = (0..<flows).map { Flows.raw(Flows.bytes($0)) }
        var out: [TCPSegmentDelivery] = []
        let clock = ContinuousClock()
        let start = clock.now
        for (index, packet) in packets.enumerated() {
            out.removeAll(keepingCapacity: true)
            engine.process(packet, nowNanoseconds: Flows.epoch + Int64(index) * 1_000_000, into: &out)
        }
        return clock.now - start
    }

    @Test("per-packet cost does not grow with the stream cap")
    func costIndependentOfCap() {
        // Warm up, then compare a tiny cap with a large one over the same
        // flood; both evict on almost every packet. A scan of the table per
        // eviction (the old behaviour) makes the large cap ~100x slower.
        _ = Self.timeFlows(2_000, cap: 16)
        let small = Self.timeFlows(30_000, cap: 64)
        let large = Self.timeFlows(30_000, cap: 8_192)
        #expect(large < small * 4, "cap 8192 took \(large), cap 64 took \(small)")
        #expect(large < .seconds(60))
    }

    @Test("a flood of TCP flows evicts the least recently active first")
    func tcpEvictsOldestFirst() {
        let cap = 1_000
        var engine = TCPReassembler.Engine(configuration: .init(maximumStreams: cap))
        var time = Flows.epoch
        var out: [TCPSegmentDelivery] = []
        for index in 0..<20_000 {
            time += 1_000_000
            engine.process(Flows.raw(Flows.bytes(index, seq: UInt32(1000 + index))), nowNanoseconds: time, into: &out)
            if index % 100 == 0 {
                // Keep flow 0 active: it must survive the flood.
                time += 1_000_000
                engine.process(
                    Flows.raw(Flows.bytes(0, seq: 1004 + UInt32(index / 100) * 4)), nowNanoseconds: time, into: &out)
            }
        }
        #expect(engine.streamCount == cap)
        // Everything is idle a day later; flush reports streams oldest first.
        let survivors = engine.flush(nowNanoseconds: time + 86_400 * Flows.second).map(\.stream)
        let expected = (19_001..<20_000).map { Flows.key($0) }
        #expect(survivors.count == cap)
        #expect(Array(survivors.prefix(900)) == Array(expected.prefix(900)))
        #expect(survivors.contains(Flows.key(0)))
        #expect(!survivors.contains(Flows.key(19_000)))
    }

    @Test("a flood of connections evicts the least recently active first")
    func connectionsEvictOldestFirst() {
        let cap = 500
        var engine = TCPConnectionAssembler.Engine(configuration: .init(maximumStreams: cap))
        for index in 0..<10_000 {
            _ = engine.process(
                Flows.raw(Flows.bytes(index, flags: 0x02, payload: [])),
                nowNanoseconds: Flows.epoch + Int64(index) * 1_000_000)
        }
        #expect(engine.connectionCount == cap)
        #expect(engine.snapshot(for: Flows.key(9_999).connection) != nil)
        #expect(engine.snapshot(for: Flows.key(9_500).connection) != nil)
        #expect(engine.snapshot(for: Flows.key(9_499).connection) == nil)
        #expect(engine.snapshot(for: Flows.key(0).connection) == nil)
    }

    @Test("a flood of first fragments evicts the least recently active datagram first")
    func datagramsEvictOldestFirst() {
        let cap = 300
        var engine = IPDefragmenter.Engine(configuration: .init(maximumDatagrams: cap))
        let inner = FragmentBuilder.innerUDP
        func first(_ id: Int) -> Packet {
            Flows.raw(FragmentBuilder.ipv4Fragment(
                offset: 0, more: true, payload: Array(inner[0..<16]), id: UInt16(id)))
        }
        func last(_ id: Int) -> Packet {
            Flows.raw(FragmentBuilder.ipv4Fragment(
                offset: 16, more: false, payload: Array(inner[16...]), id: UInt16(id)))
        }
        for id in 0..<20_000 {
            _ = engine.process(first(id), nowNanoseconds: Flows.epoch + Int64(id) * 1_000_000)
        }
        #expect(engine.pendingCount == cap)
        let time = Flows.epoch + 20_000 * 1_000_000
        // The newest datagram is still there; one evicted earlier is not.
        if case .reassembled = engine.process(last(19_999), nowNanoseconds: time) {} else {
            Issue.record("newest datagram should still be buffered")
        }
        if case .incomplete = engine.process(last(19_699), nowNanoseconds: time) {} else {
            Issue.record("evicted datagram should not reassemble")
        }
    }
}

// MARK: - DecodedStack input

@Suite("Reassembly — DecodedStack input")
struct ReassemblyStackInputTests {

    /// Decodes `bytes` through a `BorrowedPacketView` over `ring`, calls
    /// `body`, then overwrites the ring (as a capture ring would).
    static func borrowed<R>(
        _ bytes: Data, ring: UnsafeMutableBufferPointer<UInt8>, stack: inout DecodedStack,
        _ body: (DecodedStack) -> R
    ) -> R {
        _ = UnsafeMutableBufferPointer(rebasing: ring[0..<bytes.count]).initialize(from: bytes)
        let view = BorrowedPacketView(
            buffer: UnsafeBufferPointer(rebasing: ring[0..<bytes.count]),
            info: CaptureInfo(timestampNanoseconds: Flows.epoch, captureLength: bytes.count, originalLength: bytes.count),
            linkType: .raw)
        StackDecoder().decode(view, into: &stack)
        let result = body(stack)
        stack.reset()
        ring.initialize(repeating: 0xEE)
        return result
    }

    @Test("out-of-order segments from a borrowed buffer are copied before being retained")
    func borrowedTCPSegments() {
        let ring = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: 2048)
        defer { ring.deallocate() }
        var stack = DecodedStack()
        var engine = TCPReassembler.Engine()
        _ = Self.borrowed(Flows.bytes(1, seq: 999, flags: 0x02, payload: []), ring: ring, stack: &stack) {
            engine.process($0)
        }
        // "world" arrives first and is buffered; the ring is then overwritten.
        let held = Self.borrowed(Flows.bytes(1, seq: 1006, payload: Array("world".utf8)), ring: ring, stack: &stack) {
            engine.process($0, ownership: .borrowed).count
        }
        #expect(held == 0)
        // In-order bytes are delivered as slices of the (current) borrowed
        // buffer, so read them inside the borrow.
        let text = Self.borrowed(Flows.bytes(1, seq: 1000, payload: Array("hello ".utf8)), ring: ring, stack: &stack) {
            engine.process($0, ownership: .borrowed).map { String(decoding: $0.data, as: UTF8.self) }.joined()
        }
        #expect(text == "hello world")
    }

    @Test("IP fragments from a borrowed buffer are copied before being retained")
    func borrowedFragments() throws {
        let ring = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: 2048)
        defer { ring.deallocate() }
        var stack = DecodedStack()
        var engine = IPDefragmenter.Engine()
        let inner = FragmentBuilder.innerUDP
        let first = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(inner[0..<16]))
        let second = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(inner[16...]))
        let r1 = Self.borrowed(first, ring: ring, stack: &stack) { engine.process($0) }
        if case .incomplete = r1 {} else { Issue.record("expected incomplete, got \(r1)") }
        let r2 = Self.borrowed(second, ring: ring, stack: &stack) { engine.process($0) }
        let captured = try #require(r2.captured)
        #expect(captured.linkType == .raw)
        #expect(captured.info.timestampNanoseconds == Flows.epoch)
        var decoded = DecodedStack()
        StackDecoder().decode(captured, into: &decoded)
        #expect(decoded.udp?.destinationPort == 53)
        #expect(captured.decoded(using: .standard).layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("stack and Packet input produce identical deliveries")
    func stackMatchesPacket() {
        var byPacket = HTTPStreamAssembler.Engine()
        var byStack = HTTPStreamAssembler.Engine()
        let raw = "GET /a HTTP/1.1\r\nHost: x\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"
        var stack = DecodedStack()
        let decoder = StackDecoder()
        var a: [HTTPStreamEvent] = []
        var b: [HTTPStreamEvent] = []
        for packet in TCPFixtures.segments(Array(raw.utf8), chunk: 7, start: 1) {
            byPacket.process(packet, nowNanoseconds: Flows.epoch, into: &a)
            decoder.decode(packet.data, startingAt: .ipv4, into: &stack)
            byStack.process(stack, ownership: .owned, nowNanoseconds: Flows.epoch, into: &b)
        }
        #expect(a.count == 2)
        #expect(a.map(\.message.headerLength) == b.map(\.message.headerLength))
        #expect(a.map(\.body) == b.map(\.body))
        #expect(String(decoding: b[1].body, as: UTF8.self) == "abc")
    }

    @Test("the actors accept an owned DecodedStack")
    func actorStackInput() async {
        let reassembler = TCPReassembler()
        var stack = DecodedStack()
        StackDecoder().decode(Flows.captured(Flows.bytes(1), at: Flows.epoch), into: &stack)
        let out = await reassembler.process(stack)
        #expect(out.map { String(decoding: $0.data, as: UTF8.self) } == ["data"])
    }
}

// MARK: - Connection close roles

@Suite("Reassembly — TCPConnectionAssembler batch roles")
struct ConnectionBatchRoleTests {

    @Test("close keeps each half-stream's direction when both drain in one batch")
    func closeKeepsDirections() {
        var engine = TCPConnectionAssembler.Engine()
        _ = engine.process(Flows.raw(Flows.bytes(7, seq: 100, flags: 0x02, payload: [])))  // SYN
        _ = engine.process(Flows.raw(Flows.bytes(7, toServer: false, seq: 500, flags: 0x12, payload: [])))  // SYN+ACK
        // Both halves hold data behind a gap.
        _ = engine.process(Flows.raw(Flows.bytes(7, seq: 110, payload: Array("req".utf8))))
        _ = engine.process(Flows.raw(Flows.bytes(7, toServer: false, seq: 510, payload: Array("resp".utf8))))
        let events = engine.close()
        #expect(events.count == 2)
        for event in events {
            let expected: TCPDirection = event.stream == Flows.key(7) ? .clientToServer : .serverToClient
            #expect(event.direction == expected)
            #expect(event.isConnectionClosed)
            #expect(event.hasGap)
        }
        #expect(engine.connectionCount == 0)
    }

    @Test("TCPSegmentDelivery data may be a slice; contents index from startIndex")
    func deliveriesAreSlices() {
        var engine = TCPReassembler.Engine()
        let out = engine.process(Flows.raw(Flows.bytes(1, payload: Array("slice".utf8))))
        let data = out.first?.data ?? Data()
        #expect(String(decoding: data, as: UTF8.self) == "slice")
        #expect(data.first == UInt8(ascii: "s"))
        #expect(data[data.startIndex] == UInt8(ascii: "s"))
    }
}
