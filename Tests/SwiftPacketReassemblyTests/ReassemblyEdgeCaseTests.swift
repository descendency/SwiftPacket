import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// Traffic at the edges of the protocols: lost tails, reused ports, tunnels,
/// cut-off captures.
@Suite("Reassembly edge cases")
struct ReassemblyEdgeCaseTests {
    static let fin: UInt16 = 0x01, syn: UInt16 = 0x02, rst: UInt16 = 0x04, ack: UInt16 = 0x10
    static let s: Int64 = 1_000_000_000

    static func seg(_ seq: UInt32, _ flags: UInt16, _ text: String = "", server: Bool = false) -> Packet {
        TCPFixtures.packet(seq: seq, flags: flags, payload: Array(text.utf8), reverse: server)
    }
    static func flow(_ port: UInt16, seq: UInt32, flags: TCPFlags, _ text: String = "") throws -> Packet {
        let wire = try serializeLayers([
            IPv4(proto: .tcp, sourceAddress: IPv4Address(10, 0, 0, 9), destinationAddress: IPv4Address(10, 0, 0, 2)),
            TCP(sourcePort: port, destinationPort: 80, sequenceNumber: seq, flags: flags),
            Payload(Data(text.utf8)),
        ])
        return Packet.decode(wire, startingAt: .ipv4, using: .standard)
    }
    static func text(_ d: Data) -> String { String(decoding: d, as: UTF8.self) }

    // MARK: TCP

    @Test("Stale FINs cannot close a stream or move its pending end", arguments: [UInt32(100), UInt32.max - 2])
    func pendingFIN(start: UInt32) {
        var engine = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        func send(_ offset: UInt32, _ flags: UInt16, _ text: String = "") {
            engine.process(Self.seg(start &+ offset, flags, text), nowNanoseconds: 1, into: &out)
        }
        send(0, Self.syn)
        send(1, Self.ack, "abc")
        send(2, Self.ack | Self.fin)
        send(9, Self.ack | Self.fin)
        send(6, Self.ack | Self.fin)
        send(8, Self.ack | Self.fin)
        #expect(!out.contains(where: { $0.isEnd }))
        send(4, Self.ack, "de")
        #expect(out.map { Self.text($0.data) }.joined() == "abcde")
        #expect(out.filter { $0.isEnd }.count == 1)
    }

    @Test("firstWins keeps the bytes that arrived first")
    func firstWinsKeepsEarliestBytes() {
        var e = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        e.process(Self.seg(99, Self.syn), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(106, Self.ack, "AAAA"), nowNanoseconds: 1, into: &out)  // 106..<110, first
        e.process(Self.seg(103, Self.ack, "BBBBBB"), nowNanoseconds: 1, into: &out)  // 103..<109, later
        e.process(Self.seg(100, Self.ack, "123"), nowNanoseconds: 1, into: &out)
        #expect(out.map { Self.text($0.data) }.joined() == "123BBBAAAA")
    }

    @Test("Streams in a tunnel have the addresses of the inner packets")
    func streamsInTunnel() throws {
        var fromPackets = TCPReassembler.Engine()
        var fromStacks = TCPReassembler.Engine()
        var packets: [TCPSegmentDelivery] = []
        var stacks: [TCPSegmentDelivery] = []
        // Two connections through one tunnel that differ only in an inner address.
        for (host, text) in [(UInt8(3), "three"), (4, "four"), (3, "3"), (4, "4")] {
            let wire = try serializeLayers([
                IPv4(proto: .gre, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
                GRE(protocolType: .ipv4),
                IPv4(proto: .tcp, sourceAddress: IPv4Address(10, 0, 0, host), destinationAddress: IPv4Address(10, 0, 0, 9)),
                TCP(sourcePort: 4000, destinationPort: 80, sequenceNumber: text.count == 1 ? 106 - (host == 4 ? 1 : 0) : 101, flags: [.ack]),
                Payload(Data(text.utf8)),
            ])
            fromPackets.process(Packet.decode(wire, startingAt: .ipv4, using: .standard), nowNanoseconds: 1, into: &packets)
            var stack = DecodedStack()
            StackDecoder().decode(wire, startingAt: .ipv4, into: &stack)
            fromStacks.process(stack, nowNanoseconds: 1, into: &stacks)
        }
        #expect(packets.map { Self.text($0.data) } == ["three", "four", "3", "4"])
        #expect(packets.map { $0.stream.network.source } == [3, 4, 3, 4].map { Endpoint(IPv4Address(10, 0, 0, $0)) })
        #expect(packets.map(\.stream) == stacks.map(\.stream))
        #expect(packets.map(\.data) == stacks.map(\.data))
    }

    @Test("firstWins: a segment that fills a hole does not replace what is buffered")
    func firstWinsHoleFiller() {
        var e = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        e.process(Self.seg(99, Self.syn), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(104, Self.ack, "AAAA"), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(100, Self.ack, "BBBBBBBB"), nowNanoseconds: 1, into: &out)
        #expect(out.map { Self.text($0.data) }.joined() == "BBBBAAAA")
    }

    @Test("A capture that starts with a keep-alive probe")
    func keepAliveFirst() {
        var e = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        e.process(Self.seg(999, Self.ack), nowNanoseconds: 1, into: &out)  // keep-alive: SND.NXT-1
        e.process(Self.seg(1000, Self.ack, "hello"), nowNanoseconds: 2, into: &out)
        #expect(out.map { Self.text($0.data) } == ["hello"])
        e.close(into: &out)
        #expect(out.allSatisfy { !$0.hasGap })
    }

    @Test("Bytes missing before a FIN are reported as a gap", arguments: [false, true])
    func finAfterHoleReportsGap(closing: Bool) {
        var e = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        e.process(Self.seg(100, Self.syn), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(101, Self.ack, "abc"), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(110, Self.fin | Self.ack), nowNanoseconds: 1, into: &out)  // 104..<110 lost
        if closing { e.close(into: &out) } else { e.flush(nowNanoseconds: 100 * Self.s, into: &out) }
        let missing = out.reduce(0) { $0 + $1.gapLength }
        #expect(missing == 6)
        if !closing { #expect(out.last?.isEnd == true) }
    }

    @Test("A response whose end is missing is reported as cut")
    func httpTruncatedByLostTail() {
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        e.process(Self.seg(1, Self.ack, "HTTP/1.1 200 OK\r\n\r\npart", server: true), nowNanoseconds: 1, into: &ev)
        e.process(Self.seg(5000, Self.fin | Self.ack, server: true), nowNanoseconds: 1, into: &ev)
        e.flush(nowNanoseconds: 100 * Self.s, into: &ev)
        #expect(ev.map { Self.text($0.body) } == ["part"])
        #expect(ev.first?.bodyTruncated == true)
    }

    @Test("Protocol state stays within the stream limit")
    func stateStaysWithinCap() throws {
        let cfg = TCPReassembler.Configuration(maximumStreams: 4)
        var http = HTTPStreamAssembler.Engine(reassemblerConfiguration: cfg)
        var tls = TLSStreamAssembler.Engine(reassemblerConfiguration: cfg)
        var ssh = SSHStreamAssembler.Engine(reassemblerConfiguration: cfg)
        for port in 1...UInt16(200) {
            for p in [
                try Self.flow(port, seq: 0, flags: [.syn]),
                try Self.flow(port, seq: 11, flags: [.ack], "x"),
                try Self.flow(port, seq: 1, flags: [.fin, .ack]),
                try Self.flow(port, seq: 1, flags: [.ack], "GET /aaaaa"),
            ] {
                _ = http.process(p, nowNanoseconds: 1)
                _ = tls.process(p, nowNanoseconds: 1)
                _ = ssh.process(p, nowNanoseconds: 1)
            }
        }
        #expect(http.trackedStreamCount <= 4)
        #expect(tls.trackedStreamCount <= 4)
        #expect(ssh.trackedStreamCount <= 4)
    }

    @Test("HTTP state outlives a quiet spell with keep-alives")
    func httpStateOutlivesQuietSpell() {
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        e.process(Self.seg(0, Self.syn, server: true), nowNanoseconds: 1, into: &ev)
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nAAAAA"
        e.process(Self.seg(1, Self.ack, head, server: true), nowNanoseconds: 1 * Self.s, into: &ev)
        let next = UInt32(1 + head.utf8.count)
        // Keep-alive answers every 30 s: the TCP stream is never idle for 60 s.
        for t in [30, 60, 90] as [Int64] {
            e.process(Self.seg(next, Self.ack, server: true), nowNanoseconds: t * Self.s, into: &ev)
            e.flush(nowNanoseconds: t * Self.s, into: &ev)
        }
        e.process(Self.seg(next, Self.ack, "BBBBB", server: true), nowNanoseconds: 100 * Self.s, into: &ev)
        #expect(ev.map { Self.text($0.body) } == ["AAAAABBBBB"])
    }

    @Test("So does a body that runs until close")
    func untilCloseOutlivesQuietSpell() {
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        let head = "HTTP/1.1 200 OK\r\n\r\nAAAAA"
        e.process(Self.seg(1, Self.ack, head, server: true), nowNanoseconds: 1 * Self.s, into: &ev)
        let next = UInt32(1 + head.utf8.count)
        for t in [30, 60, 90] as [Int64] {
            e.process(Self.seg(next, Self.ack, server: true), nowNanoseconds: t * Self.s, into: &ev)
            e.flush(nowNanoseconds: t * Self.s, into: &ev)
        }
        e.process(Self.seg(next, Self.fin | Self.ack, server: true), nowNanoseconds: 100 * Self.s, into: &ev)
        #expect(ev.map { Self.text($0.body) } == ["AAAAA"])
    }

    @Test("An idle connection seen in one direction is dropped at once")
    func idleConnectionEvicted() {
        var e = TCPConnectionAssembler.Engine()
        var ev: [TCPConnectionEvent] = []
        e.process(Self.seg(1, Self.syn), nowNanoseconds: Self.s, into: &ev)
        e.flush(nowNanoseconds: 1000 * Self.s, into: &ev)
        #expect(e.streamCount == 0)
        #expect(e.connectionCount == 0)
    }

    @Test("A long download on a half-closed connection")
    func halfClosedDownload() {
        var e = TCPConnectionAssembler.Engine()
        var ev: [TCPConnectionEvent] = []
        e.process(Self.seg(100, Self.syn), nowNanoseconds: Self.s, into: &ev)
        e.process(Self.seg(500, Self.syn | Self.ack, server: true), nowNanoseconds: Self.s, into: &ev)
        e.process(Self.seg(101, Self.fin | Self.ack), nowNanoseconds: 2 * Self.s, into: &ev)
        var next: UInt32 = 501
        for t in 3...70 as ClosedRange<Int64> {
            e.process(Self.seg(next, Self.ack, "x", server: true), nowNanoseconds: t * Self.s, into: &ev)
            next += 1
            e.process(Self.seg(102, Self.ack), nowNanoseconds: t * Self.s, into: &ev)
        }
        e.process(Self.seg(next, Self.fin | Self.ack, server: true), nowNanoseconds: 71 * Self.s, into: &ev)
        e.process(Self.seg(102, Self.ack), nowNanoseconds: 71 * Self.s, into: &ev)
        #expect(e.connectionCount == 0)
        #expect(e.streamCount == 0)
        e.flush(nowNanoseconds: 1000 * Self.s, into: &ev)
        #expect(ev.filter { $0.isEnd && $0.direction == .clientToServer }.count == 1)
        #expect(ev.last?.isConnectionClosed == true)
    }

    @Test("A retransmit that goes on past a reset")
    func partialOverlapAfterReset() {
        var e = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        e.process(Self.seg(100, Self.syn), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(101, Self.ack, "one"), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(104, Self.rst), nowNanoseconds: 1, into: &out)
        e.process(Self.seg(101, Self.ack, "onetwo"), nowNanoseconds: 1, into: &out)
        #expect(out.map { Self.text($0.data) }.joined() == "onetwo")
    }

    // MARK: HTTP

    static func http(_ requests: [String], _ responses: [String]) -> [HTTPStreamEvent] {
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        for (texts, server) in [(requests, false), (responses, true)] {
            var seq: UInt32 = 1
            for t in texts {
                e.process(seg(seq, ack, t, server: server), nowNanoseconds: 1, into: &ev)
                seq += UInt32(t.utf8.count)
            }
        }
        return ev
    }

    @Test("A tunnel accepted by CONNECT is not a body")
    func connect() {
        let ev = Self.http(
            ["CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"],
            ["HTTP/1.1 200 Connection established\r\n\r\n", "\u{16}\u{3}\u{3}tunnelled TLS bytes"])
        #expect(ev.count == 2)
        #expect(ev.last?.message.isRequest == false)
        #expect(ev.last?.body.isEmpty == true)
    }
    @Test("A body that runs until close is reported as cut when bytes of it are missing")
    func untilCloseCutByGap() {
        var e = StreamAssembler.Engine()
        var ev: [StreamEvent] = []
        e.process(Self.seg(1, Self.ack, "HTTP/1.1 200 OK\r\n\r\npart", server: true), nowNanoseconds: 1, into: &ev)
        e.process(Self.seg(500, Self.ack, "later", server: true), nowNanoseconds: 1, into: &ev)
        e.flush(force: true, nowNanoseconds: 2, into: &ev)
        guard case .http(let event)? = ev.first else { Issue.record("no event"); return }
        #expect(ev.count == 1)
        #expect(Self.text(event.body) == "part")
        #expect(event.bodyTruncated)
    }

    @Test("A slot freed by one stream carries nothing over to the next")
    func slotsAreReused() throws {
        var e = StreamAssembler.Engine(reassemblerConfiguration: .init(maximumStreams: 3))
        var ev: [StreamEvent] = []
        for port in 1...UInt16(60) {
            // Half a request, then an end, an eviction or silence; then a whole one.
            e.process(try Self.flow(port, seq: 1, flags: [.ack], "POST /old HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc"), into: &ev)
            if port % 3 == 0 { e.process(try Self.flow(port, seq: 50, flags: [.rst]), into: &ev) }
            #expect(ev.isEmpty)
            e.process(try Self.flow(1000 + port, seq: 1, flags: [.ack], "GET /\(port) HTTP/1.1\r\n\r\n"), into: &ev)
            #expect(ev.count == 1)
            ev.removeAll()
        }
        #expect(e.streamCount == 3)
    }

    @Test("bodyFraming for CONNECT")
    func connectFraming() {
        guard case let .message(m) = HTTPFramer.parse(Data("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".utf8)) else {
            Issue.record("parse"); return
        }
        #expect(m.bodyFraming(forRequestMethod: "CONNECT") == .none)
    }

    @Test("Transfer-Encoding on two lines")
    func twoTransferEncodingLines() {
        let ev = Self.http([
            "POST /a HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            "GET /b HTTP/1.1\r\n\r\n",
        ], [])
        #expect(ev.map { Self.text($0.body) } == ["abc", ""])
    }

    @Test("A 304 has no body whatever its Content-Length")
    func framing304() {
        guard case let .message(m) = HTTPFramer.parse(
            Data("HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n".utf8)) else { Issue.record("parse"); return }
        #expect(m.bodyFraming == .none)
    }

    @Test("Content-Length: 3, 3")
    func contentLengthList() {
        let ev = Self.http(["POST /a HTTP/1.1\r\nContent-Length: 3, 3\r\n\r\nabc", "GET /b HTTP/1.1\r\n\r\n"], [])
        #expect(ev.map { Self.text($0.body) } == ["abc", ""])
    }
    @Test("contentLength is never negative")
    func contentLengthProperty() {
        guard case let .message(m) = HTTPFramer.parse(
            Data("POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n".utf8)) else { Issue.record("parse"); return }
        #expect(m.contentLength == nil)
    }
    @Test("A coding other than chunked overrides Content-Length")
    func codingNotChunked() {
        let ev = Self.http(["GET / HTTP/1.1\r\n\r\n"],
            ["HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 2\r\n\r\nabcdef"])
        #expect(ev.count == 1)  // read until close, so not complete yet
    }

    @Test("An empty line before a request")
    func emptyLineBeforeRequest() {
        let ev = Self.http([
            "POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc\r\n", "GET /b HTTP/1.1\r\n\r\n",
        ], [])
        #expect(ev.count == 2)
    }

    @Test("A long chunk extension, however it is cut", arguments: [100_000, 100])
    func chunkExtensionSegmentation(cut: Int) {
        let text = "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;sig=" + String(repeating: "f", count: 400)
            + "\r\nabc\r\n0\r\n\r\n"
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        for p in TCPFixtures.segments(Array(text.utf8), chunk: cut, start: 1) { e.process(p, nowNanoseconds: 1, into: &ev) }
        #expect(ev.map { Self.text($0.body) } == ["abc"])
    }

    @Test("close reports streams least recently active first")
    func closeOrder() throws {
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        for port in 1...UInt16(20) {
            e.process(try Self.flow(port, seq: 1, flags: [.ack], "HTTP/1.1 200 OK\r\n\r\n\(port)"),
                nowNanoseconds: Int64(port), into: &ev)
        }
        e.close(into: &ev)
        let expected = (1...20).map { (port: Int) -> String in "\(port)" }
        #expect(ev.map { Self.text($0.body) } == expected)
    }

    // MARK: TLS / SSH

    static func serverHello13(random: [UInt8]) -> [UInt8] {
        let ext = TLSFixtures.ext(43, TLSFixtures.u16(0x0304)) + TLSFixtures.ext(51, TLSFixtures.u16(0x0017))
        var hello: [UInt8] = TLSFixtures.u16(0x0303)
        hello += random
        hello.append(0)
        hello += TLSFixtures.u16(0x1301)
        hello.append(0)
        hello += TLSFixtures.u16(UInt16(ext.count))
        return hello + ext
    }

    @Test("The ServerHello after a HelloRetryRequest is reported")
    func helloRetryRequest() {
        var e = TLSStreamAssembler.Engine()
        var ev: [TLSHandshakeEvent] = []
        let hrr = TLSFixtures.record(type: 22, TLSFixtures.handshake(
            type: 2, Self.serverHello13(random: Array(TLSServerHello.helloRetryRequestRandom)))) + TLSFixtures.record(type: 20, [1])
        let sh = TLSFixtures.record(type: 22, TLSFixtures.handshake(
            type: 2, Self.serverHello13(random: [UInt8](repeating: 7, count: 32))))
        e.process(TCPFixtures.packet(seq: 1, flags: Self.ack, payload: hrr, reverse: true), nowNanoseconds: 1, into: &ev)
        e.process(TCPFixtures.packet(seq: 1 + UInt32(hrr.count), flags: Self.ack, payload: sh, reverse: true),
            nowNanoseconds: 1, into: &ev)
        #expect(ev.contains { $0.tls.serverHello?.isHelloRetryRequest == false })
    }

    static func kex() -> [UInt8] {
        var p: [UInt8] = [20] + [UInt8](repeating: 0xAB, count: 16)
        for l in ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
            p += [0, 0, 0, UInt8(l.utf8.count)] as [UInt8]
            p += Array(l.utf8)
        }
        return binary(p + [UInt8](repeating: 0, count: 5))
    }
    static func binary(_ payload: [UInt8]) -> [UInt8] {
        let n = payload.count + 5
        let header: [UInt8] = [0, 0, UInt8(n >> 8), UInt8(n & 0xFF), 4]
        return header + payload + [UInt8](repeating: 0, count: 4)
    }
    static func ssh(_ parts: [[UInt8]]) -> [String] {
        var e = SSHStreamAssembler.Engine()
        var ev: [SSHStreamEvent] = []
        var seq: UInt32 = 1
        for p in parts {
            e.process(TCPFixtures.packet(seq: seq, flags: ack, payload: p, reverse: true), nowNanoseconds: 1, into: &ev)
            seq += UInt32(p.count)
        }
        return ev.map { if case .kexInit = $0.discovery { return "kex" } else { return "id" } }
    }

    @Test("SSH messages to ignore before KEXINIT")
    func ignoreBeforeKex() {
        #expect(Self.ssh([Array("SSH-2.0-x\r\n".utf8), Self.kex()]) == ["id", "kex"])
        #expect(Self.ssh([Array("SSH-2.0-x\r\n".utf8), Self.binary([2, 0, 0, 0, 1, 65]), Self.kex()]) == ["id", "kex"])
    }
    @Test("UTF-8 text before an SSH banner")
    func utf8PreBanner() {
        #expect(Self.ssh([Array("Grüße\r\nSSH-2.0-x\r\n".utf8), Self.kex()]) == ["id", "kex"])
    }

    // MARK: IP

    static func v6(next: UInt8, _ payload: [UInt8], last: UInt8 = 2) -> [UInt8] {
        let (high, low) = (UInt8(payload.count >> 8), UInt8(payload.count & 0xFF))
        let start: [UInt8] = [0x60, 0, 0, 0, high, low, next, 64]
        let source: [UInt8] = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        let destination: [UInt8] = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
        return start + source + destination + payload
    }
    static func fh(next: UInt8 = 17, offset: Int, more: Bool, id: UInt8 = 9) -> [UInt8] {
        let w = UInt16(offset) | (more ? 1 : 0)
        return [next, 0, UInt8(w >> 8), UInt8(w & 0xFF), 0, 0, 0, id]
    }
    static func p6(_ b: [UInt8]) -> Packet { Packet.decode(Data(b), startingAt: .ipv6, using: .standard) }
    static let inner = FragmentBuilder.innerUDP  // 37 bytes

    static func defrag(_ packets: [Packet]) -> [Data] {
        var e = IPDefragmenter.Engine()
        return packets.compactMap {
            if case let .reassembled(p) = e.process($0, nowNanoseconds: 1) { return p.data } else { return nil }
        }
    }

    @Test("IPv6 fragments that differ in next header")
    func nextHeaderNotInKey() {
        let r = Self.defrag([
            Self.p6(Self.v6(next: 44, Self.fh(next: 17, offset: 0, more: true) + Self.inner[0..<16])),
            Self.p6(Self.v6(next: 44, Self.fh(next: 60, offset: 16, more: false) + Self.inner[16...])),
        ])
        #expect(r.map { Array($0) } == [Self.v6(next: 17, Array(Self.inner))])
    }

    @Test("Extension headers before the fragment header are kept")
    func perFragmentHeadersKept() {
        let hbh: [UInt8] = [44, 0, 5, 2, 0, 0, 1, 0]
        let r = Self.defrag([
            Self.p6(Self.v6(next: 0, hbh + Self.fh(offset: 0, more: true) + Self.inner[0..<16])),
            Self.p6(Self.v6(next: 0, hbh + Self.fh(offset: 16, more: false) + Self.inner[16...])),
        ])
        #expect(r.map { Array($0) } == [Self.v6(next: 0, [17, 0, 5, 2, 0, 0, 1, 0] + Array(Self.inner))])
    }

    @Test("An atomic fragment is not mixed with others")
    func atomicFragmentIsolated() {
        let atomic = [UInt8](repeating: 0x55, count: 24)
        let r = Self.defrag([
            Self.p6(Self.v6(next: 44, Self.fh(offset: 0, more: true) + Self.inner[0..<16])),
            Self.p6(Self.v6(next: 44, Self.fh(offset: 0, more: false) + atomic)),
            Self.p6(Self.v6(next: 44, Self.fh(offset: 16, more: false) + Self.inner[16...])),
        ])
        #expect(r.map { Array($0) } == [Self.v6(next: 17, atomic), Self.v6(next: 17, Array(Self.inner))])
    }

    @Test("A fragment inside an IPv6 tunnel")
    func fragmentInsideIPv6Tunnel() {
        let r = Self.defrag([
            Self.p6(Self.v6(next: 41, Self.v6(next: 44, Self.fh(offset: 0, more: true) + Self.inner[0..<16], last: 9))),
            Self.p6(Self.v6(next: 41, Self.v6(next: 44, Self.fh(offset: 16, more: false) + Self.inner[16...], last: 9))),
        ])
        #expect(r.map { Array($0) } == [Self.v6(next: 17, Array(Self.inner), last: 9)])
    }

    @Test("A fragment inside 6in4, from every kind of input")
    func fragmentIn6in4() throws {
        // 6in4: an IPv6 fragment inside an unfragmented IPv4 packet.
        func sixInFour(_ f: [UInt8]) throws -> CapturedPacket {
            let wire = try serializeLayers([
                IPv4(proto: .ipv6, sourceAddress: IPv4Address(1, 1, 1, 1), destinationAddress: IPv4Address(2, 2, 2, 2)),
                Payload(Data(f)),
            ])
            return CapturedPacket(data: wire,
                info: CaptureInfo(timestampNanoseconds: 1, captureLength: wire.count, originalLength: wire.count), linkType: .raw)
        }
        let a = try sixInFour(Self.v6(next: 44, Self.fh(offset: 0, more: true) + Self.inner[0..<16]))
        let b = try sixInFour(Self.v6(next: 44, Self.fh(offset: 16, more: false) + Self.inner[16...]))
        var viaPacket = IPDefragmenter.Engine(), viaCaptured = IPDefragmenter.Engine()
        _ = viaPacket.process(a.decoded(using: .standard))
        let p = viaPacket.process(b.decoded(using: .standard))
        guard case .reassembled = p else { Issue.record("Packet path did not reassemble"); return }
        #expect(IPDefragmenter.mayBeFragment(a))
        _ = viaCaptured.process(a)
        guard case .reassembled = viaCaptured.process(b) else { Issue.record("CapturedPacket path missed the fragments"); return }

        var stack = DecodedStack(), viaStack = IPDefragmenter.Engine()
        StackDecoder().decode(a, into: &stack)
        _ = viaStack.process(stack)
        StackDecoder().decode(b, into: &stack)
        #expect(viaStack.process(stack).captured.map { Array($0.data) } == Self.v6(next: 17, Array(Self.inner)))
    }

    @Test("A stack finds the header that a fragment inside a tunnel belongs to", arguments: [false, true])
    func fragmentInTunnelFromStack(outerIsIPv6: Bool) throws {
        var engine = IPDefragmenter.Engine()
        var stack = DecodedStack()
        var results: [[UInt8]] = []
        for (offset, bytes) in [(0, Self.inner[0..<16]), (16, Self.inner[16...])] {
            let inner = FragmentBuilder.ipv4Fragment(offset: offset, more: offset == 0, payload: Array(bytes))
            let wire = outerIsIPv6
                ? Data(Self.v6(next: 4, Array(inner)))
                : try serializeLayers([
                    IPv4(
                        proto: IPProtocol(rawValue: 4), sourceAddress: IPv4Address(1, 1, 1, 1),
                        destinationAddress: IPv4Address(2, 2, 2, 2)),
                    Payload(inner),
                ])
            let info = CaptureInfo(timestampNanoseconds: 1, captureLength: wire.count, originalLength: wire.count)
            let captured = CapturedPacket(data: wire, info: info, linkType: .raw)
            #expect(IPDefragmenter.mayBeFragment(captured))
            StackDecoder().decode(captured, into: &stack)
            if let done = engine.process(stack).captured { results.append(Array(done.data)) }
        }
        #expect(results.count == 1)
        #expect(results.first.map { Array($0.dropFirst(20)) } == Array(Self.inner))
    }

    @Test("mayBeFragment looks into UDP tunnels, and only those", arguments: [(4789, true), (2152, true), (53, false)])
    func mayBeFragmentUDP(port: Int, expected: Bool) throws {
        let wire = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: IPv4Address(1, 1, 1, 1), destinationAddress: IPv4Address(2, 2, 2, 2)),
            UDP(sourcePort: 40_000, destinationPort: UInt16(port)),
            Payload(Data(count: 60)),
        ])
        let info = CaptureInfo(timestampNanoseconds: 1, captureLength: wire.count, originalLength: wire.count)
        #expect(IPDefragmenter.mayBeFragment(CapturedPacket(data: wire, info: info, linkType: .raw)) == expected)
    }

    @Test("An IPv6 fragment of odd length is dropped")
    func v6LengthNotMultipleOf8() {
        let r = Self.defrag([
            Self.p6(Self.v6(next: 44, Self.fh(offset: 0, more: true) + Self.inner[0..<13])),
            Self.p6(Self.v6(next: 44, Self.fh(offset: 8, more: false) + Self.inner[8...])),
        ])
        #expect(r.isEmpty)
    }

    @Test("A datagram has the time of the fragment that completed it")
    func stackTimestamp() throws {
        func cap(_ d: Data, _ t: Int64) -> CapturedPacket {
            CapturedPacket(data: d, info: CaptureInfo(timestampNanoseconds: t, captureLength: d.count, originalLength: d.count), linkType: .raw)
        }
        let a = cap(FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(Self.inner[0..<16])), 100 * Self.s)
        let b = cap(FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(Self.inner[16...])), 90 * Self.s)
        var e = IPDefragmenter.Engine(), f = IPDefragmenter.Engine()
        _ = f.process(a)
        #expect(f.process(b).captured?.info.timestampNanoseconds == 90 * Self.s)
        var stack = DecodedStack()
        StackDecoder().decode(a, into: &stack); _ = e.process(stack)
        StackDecoder().decode(b, into: &stack)
        #expect(e.process(stack).captured?.info.timestampNanoseconds == 90 * Self.s)
    }

    @Test("A fragment that also says Don't Fragment is reassembled")
    func dontFragment() {
        let pieces = [(0, Self.inner[0..<16]), (16, Self.inner[16...])].map { offset, bytes in
            var data = FragmentBuilder.ipv4Fragment(offset: offset, more: offset == 0, payload: Array(bytes))
            data[6] |= 0x40
            return Packet.decode(data, startingAt: .ipv4, using: .standard)
        }
        #expect(Self.defrag(pieces).count == 1)
    }

    @Test("A cut-off last fragment does not complete a datagram")
    func truncatedLastFragment() {
        let a = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(Self.inner[0..<16]))
        let b = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(Self.inner[16...])).prefix(30)
        #expect(Self.defrag([a, Data(b)].map { Packet.decode($0, startingAt: .ipv4, using: .standard) }).isEmpty)
    }

    @Test("A cut-off segment with a FIN")
    func finSegmentCutBySnaplen() {
        // 10 payload bytes and a FIN on the wire, 5 bytes captured.
        let whole = Self.seg(101, Self.fin | Self.ack, "helloworld").data
        let cut = Packet.decode(Data(whole.dropLast(5)), startingAt: .ipv4, using: .standard)
        var e = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        e.process(Self.seg(100, Self.syn), nowNanoseconds: 1, into: &out)
        e.process(cut, nowNanoseconds: 1, into: &out)
        e.flush(nowNanoseconds: 100 * Self.s, into: &out)
        let total = out.reduce(0) { $0 + $1.data.count + $1.gapLength }
        #expect(total == 10)
    }

    static func httpEvents(_ packets: [Packet]) -> [String] {
        var e = HTTPStreamAssembler.Engine()
        var ev: [HTTPStreamEvent] = []
        for p in packets { e.process(p, nowNanoseconds: 1, into: &ev) }
        return ev.compactMap { $0.message.isRequest ? nil : text($0.body) }
    }
    static let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    @Test("A HEAD is forgotten when its ports are reused")
    func staleHEADAcrossConnections() {
        // The server closes an idle connection just as a HEAD is sent on it;
        // a new connection then reuses the ports.
        #expect(Self.httpEvents([
            Self.seg(100, Self.syn), Self.seg(500, Self.syn | Self.ack, server: true),
            Self.seg(501, Self.fin | Self.ack, server: true),
            Self.seg(101, Self.ack, "HEAD / HTTP/1.1\r\n\r\n"),
            Self.seg(502, Self.rst, server: true),
            Self.seg(9000, Self.syn), Self.seg(7000, Self.syn | Self.ack, server: true),
            Self.seg(9001, Self.ack, "GET / HTTP/1.1\r\n\r\n"),
            Self.seg(7001, Self.ack, Self.ok, server: true),
        ]) == ["ok"])
    }

    @Test("A HEAD sent with the SYN on reused ports is remembered")
    func fastOpenHEADOnReusedPorts() {
        #expect(Self.httpEvents([
            Self.seg(100, Self.syn), Self.seg(500, Self.syn | Self.ack, server: true),
            Self.seg(9000, Self.syn, "HEAD / HTTP/1.1\r\n\r\n"), Self.seg(7000, Self.syn | Self.ack, server: true),
            Self.seg(7001, Self.ack, "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n" + Self.ok, server: true),
        ]) == ["", "ok"])
    }

    // MARK: models

    @Test("firstWins against a byte-by-byte model")
    func firstWinsModel() {
        var bad = 0
        for seed in 0..<200 as Range<UInt64> {
            var r = SplitMix64(seed: seed)
            let start: UInt32 = seed % 2 == 0 ? 1000 : .max - 50
            var e = TCPReassembler.Engine()
            var out: [TCPSegmentDelivery] = []
            e.process(TCPFixtures.packet(seq: start &- 1, flags: 2), nowNanoseconds: 1, into: &out)
            var model = [UInt8?](repeating: nil, count: 260)
            for piece in 1...30 as ClosedRange<UInt8> {
                let o = Int.random(in: 1..<200, using: &r), n = Int.random(in: 1...60, using: &r)
                for i in o..<(o + n) where model[i] == nil { model[i] = piece }
                e.process(TCPFixtures.packet(seq: start &+ UInt32(o), flags: 0x10, payload: [UInt8](repeating: piece, count: n)), nowNanoseconds: 1, into: &out)
            }
            e.process(TCPFixtures.packet(seq: start, flags: 0x10, payload: [0]), nowNanoseconds: 1, into: &out)
            model[0] = 0
            if out.flatMap({ Array($0.data) }) != model.prefix(while: { $0 != nil }).compactMap({ $0 }) { bad += 1 }
        }
        #expect(bad == 0)
    }

    /// Consistent bytes, random cuts, loss, duplication, reordering, caps, flushes, FIN.
    /// Every delivery must continue where the last ended (plus its gap), with the right bytes.
    @Test("Every byte is delivered once or counted as a gap", arguments: [TCPReassembler.OverlapPolicy.firstWins, .lastWins])
    func accounting(policy: TCPReassembler.OverlapPolicy) {
        var bad: [String] = []
        for seed in 0..<3000 as Range<UInt64> {
            var r = SplitMix64(seed: seed)
            let start = UInt32.max - UInt32.random(in: 0...400, using: &r)
            let bytes = (0..<600).map { _ in UInt8.random(in: 0...255, using: &r) }
            var packets: [(Int, Int)] = []
            for _ in 0..<60 {
                let o = Int.random(in: 0..<600, using: &r)
                packets.append((o, min(600, o + Int.random(in: 1...50, using: &r))))
            }
            packets.sort { $0.0 < $1.0 }
            for i in packets.indices { packets.swapAt(i, min(packets.count - 1, i + Int.random(in: 0...4, using: &r))) }
            var e = TCPReassembler.Engine(configuration: .init(maximumBufferedBytes: seed % 3 == 0 ? 80 : 1 << 20, overlapPolicy: policy))
            var out: [TCPSegmentDelivery] = []
            e.process(TCPFixtures.packet(seq: start &- 1, flags: 2), nowNanoseconds: 1, into: &out)
            for p in packets {
                let f: UInt16 = p.1 == 600 && Bool.random(using: &r) ? 0x11 : 0x10
                e.process(TCPFixtures.packet(seq: start &+ UInt32(p.0), flags: f, payload: Array(bytes[p.0..<p.1])), nowNanoseconds: 1, into: &out)
                if Int.random(in: 0..<30, using: &r) == 0 { e.flush(force: true, nowNanoseconds: 1, into: &out) }
            }
            e.flush(nowNanoseconds: 1000 * Self.s, into: &out)
            var at = 0, ends = 0
            for d in out {
                at += d.gapLength
                if d.sequenceNumber != start &+ UInt32(at) { bad.append("\(seed) seq"); break }
                if Array(d.data) != Array(bytes[at..<(at + d.data.count)]) { bad.append("\(seed) bytes"); break }
                at += d.data.count
                if d.isEnd { ends += 1 } else if ends > 0 { bad.append("\(seed) after end") }
            }
            if ends != 1 { bad.append("\(seed) ends \(ends)") }
        }
        #expect(bad.isEmpty, "\(bad.count) \(bad.prefix(5))")
    }

    /// Random valid message sequences, cut at random places, against one-segment delivery.
    @Test("HTTP messages cut at random places")
    func httpCuts() {
        var bad: [String] = []
        for seed in 0..<1500 as Range<UInt64> {
            var r = SplitMix64(seed: seed)
            var text = "", expected: [String] = []
            let eol = Bool.random(using: &r) ? "\r\n" : "\n"
            for _ in 0..<Int.random(in: 1...5, using: &r) {
                let body = String((0..<Int.random(in: 0...40, using: &r)).map { _ in "ab\r\n0; :GET".randomElement(using: &r)! })
                let n = Array(body.utf8)
                switch Int.random(in: 0..<3, using: &r) {
                case 0: text += "GET / HTTP/1.1\(eol)A: b\(eol)\(eol)"; expected.append("")
                case 1: text += "POST / HTTP/1.1\(eol)Content-Length: \(n.count)\(eol)\(eol)" + body; expected.append(body)
                default:
                    text += "PUT / HTTP/1.1\(eol)Transfer-Encoding: chunked\(eol)\(eol)"
                    var i = 0
                    while i < n.count {
                        let c = min(n.count - i, Int.random(in: 1...9, using: &r))
                        let chunkExtension = Bool.random(using: &r) ? ";x=y" : ""
                        let chunk = String(decoding: n[i..<(i + c)], as: UTF8.self)
                        text += "\(String(c, radix: 16))\(chunkExtension)\r\n\(chunk)\r\n"
                        i += c
                    }
                    text += "0\r\n" + (Bool.random(using: &r) ? "T: v\r\nU: w\r\n" : "") + "\r\n"
                    expected.append(body)
                }
            }
            var e = HTTPStreamAssembler.Engine()
            var ev: [HTTPStreamEvent] = []
            let all = Array(text.utf8)
            var i = 0
            while i < all.count {
                let c = min(all.count - i, Int.random(in: 1...30, using: &r))
                e.process(TCPFixtures.packet(seq: UInt32(1 + i), flags: 0x10, payload: Array(all[i..<(i + c)])), nowNanoseconds: 1, into: &ev)
                i += c
            }
            if ev.map({ Self.text($0.body) }) != expected { bad.append("\(seed)") }
        }
        #expect(bad.isEmpty, "\(bad.count) \(bad.prefix(5))")
    }

    /// Whole connections, both ways, locally reordered and duplicated.
    @Test("Whole connections, reordered and repeated")
    func connections() {
        var bad: [String] = []
        for seed in 0..<3000 as Range<UInt64> {
            var r = SplitMix64(seed: seed)
            var e = TCPConnectionAssembler.Engine()
            var ev: [TCPConnectionEvent] = []
            for round in 0..<2 as Range<UInt32> {
                let isn = [UInt32.random(in: 0...(.max), using: &r), UInt32.random(in: 0...(.max), using: &r)]
                var next = [isn[0] &+ 1, isn[1] &+ 1]
                var sent = ["", ""]
                var packets: [Packet] = []
                for i in 0..<20 {
                    let side = Int.random(in: 0...1, using: &r)
                    if Bool.random(using: &r) {
                        let t = "\(round)\(side)\(i)."
                        packets.append(Self.seg(next[side], Self.ack, t, server: side == 1))
                        next[side] &+= UInt32(t.utf8.count); sent[side] += t
                    } else { packets.append(Self.seg(next[side], Self.ack, server: side == 1)) }
                }
                packets.append(Self.seg(next[0], Self.fin | Self.ack))
                packets.append(Self.seg(next[1], Self.ack, server: true))
                packets.append(Self.seg(next[1], Self.fin | Self.ack, server: true))
                packets.append(Self.seg(next[0] &+ 1, Self.ack))
                for _ in 0..<4 { packets.append(packets[Int.random(in: 10..<packets.count, using: &r)]) }
                for i in packets.indices { packets.swapAt(i, min(packets.count - 1, i + Int.random(in: 0...3, using: &r))) }
                packets = [Self.seg(isn[0], Self.syn), Self.seg(isn[1], Self.syn | Self.ack, server: true)] + packets
                ev = []
                for p in packets { e.process(p, nowNanoseconds: 1, into: &ev) }
                for (side, d) in [(0, TCPDirection.clientToServer), (1, .serverToClient)] {
                    let mine = ev.filter { $0.direction == d }
                    if mine.map({ Self.text($0.data) }).joined() != sent[side] { bad.append("\(seed) data") }
                    if mine.filter(\.isEnd).count != 1 { bad.append("\(seed) ends") }
                }
                if ev.filter(\.isConnectionClosed).count != 1 { bad.append("\(seed) closed") }
                if e.connectionCount != 0 || e.streamCount != 0 { bad.append("\(seed) left \(e.connectionCount) \(e.streamCount)") }
            }
        }
        #expect(bad.isEmpty, "\(bad.count) \(bad.prefix(8))")
    }

    // MARK: aliasing

    @Test("Events do not alias a borrowed buffer")
    func eventsDoNotAlias() {
        let ring = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: 8192)
        defer { ring.deallocate() }
        var stack = DecodedStack()
        var e = StreamAssembler.Engine()
        var ev: [StreamEvent] = []
        func feed(_ p: Packet) {
            ReassemblyStackInputTests.borrowed(p.data, ring: ring, stack: &stack) { e.process($0, ownership: .borrowed, into: &ev) }
        }
        feed(Self.seg(1, Self.ack, "POST /path HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nbo"))
        let l = UInt32("POST /path HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nbo".utf8.count)
        feed(Self.seg(1 + l, Self.ack, "dyHTTP/1.1 200 OK\r\n\r\nxyz"))
        feed(Self.seg(1 + l + 24, Self.ack, "more"))
        let ch = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody()))
        feed(TCPFixtures.packet(seq: 1, flags: Self.ack, payload: ch, reverse: true))
        e.close(into: &ev)
        var bodies: [String] = []
        for x in ev {
            switch x {
            case .http(let h): bodies.append(Self.text(h.body) + "|" + Self.text(h.message.rawHeaderBlock))
            case .tls(let t):
                #expect(t.tls.clientHello?.serverName == "example.com")
                #expect(Array(t.tls.layerContents) == ch)
                #expect(Array(t.tls.records[0].fragment) == Array(ch[5...]))
            case .ssh: break
            }
        }
        #expect(bodies == ["body|Host: h\r\nContent-Length: 4", "xyzmore|"])
        #expect(ev.count == 3)
    }
}

@Suite("HTTP header names")
struct HTTPHeaderNameTests {
    @Test("Only the case of ASCII letters is ignored")
    func asciiOnly() throws {
        let head = "HTTP/1.1 200 OK\r\nTran\u{17F}fer-Encoding: chunked\r\nCOO\u{212A}IE: a\r\nconTent-LENGTH: 2\r\n[x: b\r\n\r\nhi"
        guard case .message(let message) = HTTPFramer.parse(Data(head.utf8)) else {
            Issue.record("not a message")
            return
        }
        #expect(message.bodyFraming == .length(2))
        #expect(message.header("Content-Length") == "2")
        #expect(message.header("Transfer-Encoding") == nil)
        #expect(message.header("Cookie") == nil)
        #expect(message.headers(named: "{x") == [])
        #expect(message.headers(named: "[X") == ["b"])
    }
}
