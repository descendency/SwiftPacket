import Foundation

import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// A deterministic corpus of reassembly inputs (TCP streams with reordering,
/// retransmits, overlaps, gaps, FIN/RST, idle jumps and table caps; IP
/// fragments under every overlap policy; HTTP keep-alive / chunked /
/// close-delimited messages; TLS flights split across segments; SSH banners
/// and KEXINIT), plus a transcript format for each assembler's output.
///
/// Every step carries an explicit time on a whole-millisecond grid and the
/// timeouts are offset by half a millisecond, so idleness never ties and the
/// transcript does not depend on how a time is represented internally.
///
/// Cross-stream ordering inside one `flush`/`close` result is not part of the
/// contract (it followed dictionary order, which is randomly seeded per
/// process), so those results are stably sorted by stream before recording.
enum ReassemblyCorpus {

    // MARK: - Steps

    /// One call into an assembler.
    enum Step {
        /// Bare IP bytes (decode from `.ipv4` / `.ipv6`) and the call's time.
        case packet(Data, isIPv6: Bool, time: Date)
        case flush(force: Bool, time: Date)
        case close(time: Date)
    }

    struct Scenario {
        let name: String
        let steps: [Step]
        /// Scenario-specific knobs, interpreted by each family.
        let variant: Int
    }

    // MARK: - Helpers

    static func fnv(_ bytes: some Sequence<UInt8>) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in bytes {
            hash ^= UInt64(byte)
            hash = hash &* 0x0000_0100_0000_01B3
        }
        let hex = String(hash, radix: 16)
        return String(repeating: "0", count: 16 - hex.count) + hex
    }

    static func digest(_ data: Data) -> String { "\(data.count):\(fnv(data).prefix(10))" }

    static func packet(from bytes: Data, isIPv6: Bool) -> Packet {
        Packet.decode(bytes, startingAt: isIPv6 ? .ipv6 : .ipv4, using: .standard)
    }

    /// Times on a whole-millisecond grid from a fixed 2023 epoch.
    struct Clock {
        var milliseconds: Int64 = 1_700_000_000_000
        mutating func advance(_ rng: inout SplitMix64, idleJump: Double = 0.02, jumpSeconds: Int64 = 61)
            -> Date
        {
            milliseconds += Int64(rng.next() % 1500) + 1
            if Double(rng.next() % 10_000) / 10_000 < idleJump {
                milliseconds += jumpSeconds * 1000
            }
            return Date(timeIntervalSince1970: Double(milliseconds) / 1000)
        }
    }

    static func random(_ rng: inout SplitMix64, _ range: ClosedRange<Int>) -> Int {
        range.lowerBound + Int(rng.next() % UInt64(range.count))
    }

    static func chance(_ rng: inout SplitMix64, _ p: Double) -> Bool {
        Double(rng.next() % 10_000) / 10_000 < p
    }

    static func randomBytes(_ rng: inout SplitMix64, count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8(truncatingIfNeeded: rng.next()) }
    }

    // MARK: - TCP packets

    struct Endpoints {
        let clientIP: [UInt8]
        let serverIP: [UInt8]
        let clientPort: UInt16
        let serverPort: UInt16
    }

    static func tcpBytes(
        _ ends: Endpoints, toServer: Bool, seq: UInt32, flags: UInt16, payload: [UInt8]
    ) -> Data {
        let srcIP = toServer ? ends.clientIP : ends.serverIP
        let dstIP = toServer ? ends.serverIP : ends.clientIP
        let srcPort = toServer ? ends.clientPort : ends.serverPort
        let dstPort = toServer ? ends.serverPort : ends.clientPort
        let total = 40 + payload.count
        var bytes: [UInt8] = [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0x00, 0x40, 0x06, 0, 0]
        bytes += srcIP
        bytes += dstIP
        let offsetFlags = UInt16(5) << 12 | flags
        bytes += [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF), UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)]
        bytes += [UInt8(seq >> 24), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF)]
        bytes += [0, 0, 0, 0, UInt8(offsetFlags >> 8), UInt8(offsetFlags & 0xFF), 0xFF, 0xFF, 0, 0, 0, 0]
        bytes += payload
        return Data(bytes)
    }

    /// Builds one direction's packets: optional SYN, the bytes cut into random
    /// segments with local reordering, exact retransmits, conflicting
    /// overlaps (bytes XOR 0x20, so overlap policies disagree), dropped
    /// segments (gaps), and an optional FIN or RST.
    static func plan(
        _ bytes: [UInt8], ends: Endpoints, toServer: Bool, isn: UInt32, rng: inout SplitMix64,
        lossy: Bool, handshake: Bool
    ) -> [Data] {
        var out: [Data] = []
        if handshake {
            out.append(tcpBytes(ends, toServer: toServer, seq: isn, flags: toServer ? 0x02 : 0x12, payload: []))
        }
        let base = isn &+ 1
        var segments: [(offset: Int, bytes: [UInt8])] = []
        var offset = 0
        while offset < bytes.count {
            let length = min(random(&rng, 1...300), bytes.count - offset)
            segments.append((offset, Array(bytes[offset..<(offset + length)])))
            offset += length
        }
        var perturbed: [(offset: Int, bytes: [UInt8])] = []
        for segment in segments {
            if lossy && chance(&rng, 0.05) { continue }  // dropped: a gap
            perturbed.append(segment)
            if chance(&rng, 0.1) { perturbed.append(segment) }  // exact retransmit
            if chance(&rng, 0.1), !bytes.isEmpty {
                // Conflicting overlap anywhere in the stream.
                let start = random(&rng, 0...(bytes.count - 1))
                let end = min(bytes.count, start + random(&rng, 1...200))
                perturbed.append((start, bytes[start..<end].map { $0 ^ 0x20 }))
            }
        }
        // Local reordering within windows of up to four segments.
        var index = 0
        while index < perturbed.count {
            let window = min(random(&rng, 1...4), perturbed.count - index)
            if window > 1 && chance(&rng, 0.35) {
                var slice = Array(perturbed[index..<(index + window)])
                for i in stride(from: slice.count - 1, to: 0, by: -1) {
                    slice.swapAt(i, random(&rng, 0...i))
                }
                perturbed.replaceSubrange(index..<(index + window), with: slice)
            }
            index += window
        }
        for segment in perturbed {
            out.append(
                tcpBytes(ends, toServer: toServer, seq: base &+ UInt32(segment.offset), flags: 0x18,
                         payload: segment.bytes))
        }
        let ending = random(&rng, 0...9)
        let endSeq = base &+ UInt32(bytes.count)
        if ending < 5 {
            out.append(tcpBytes(ends, toServer: toServer, seq: endSeq, flags: 0x11, payload: []))
        } else if ending == 5 {
            let at = out.isEmpty ? 0 : random(&rng, 0...out.count)
            out.insert(tcpBytes(ends, toServer: toServer, seq: endSeq, flags: 0x04, payload: []), at: at)
        }
        return out
    }

    /// Interleaves per-direction packet lists (each keeps its own order),
    /// adding times and occasional flushes, and a final close.
    static func interleave(
        _ lists: [[Data]], rng: inout SplitMix64, flushChance: Double = 0.03, idleJump: Double = 0.02,
        jumpSeconds: Int64 = 61, isIPv6: [Bool]? = nil
    ) -> [Step] {
        var cursors = [Int](repeating: 0, count: lists.count)
        var clock = Clock()
        var steps: [Step] = []
        while true {
            let open = lists.indices.filter { cursors[$0] < lists[$0].count }
            guard !open.isEmpty else { break }
            let pick = open[random(&rng, 0...(open.count - 1))]
            let time = clock.advance(&rng, idleJump: idleJump, jumpSeconds: jumpSeconds)
            steps.append(.packet(lists[pick][cursors[pick]], isIPv6: isIPv6?[pick] ?? false, time: time))
            cursors[pick] += 1
            if chance(&rng, flushChance) {
                steps.append(.flush(force: chance(&rng, 0.4), time: clock.advance(&rng, idleJump: idleJump)))
            }
        }
        if chance(&rng, 0.5) {
            steps.append(.flush(force: false, time: clock.advance(&rng, idleJump: 0.5)))
        }
        steps.append(.close(time: clock.advance(&rng, idleJump: 0)))
        return steps
    }

    static func endpoints(_ index: Int, _ rng: inout SplitMix64) -> Endpoints {
        Endpoints(
            clientIP: [10, 0, UInt8(index & 0xFF), 1], serverIP: [10, 1, 0, UInt8(1 + index % 3)],
            clientPort: UInt16(40_000 + index), serverPort: [80, 443, 22, 8080][index % 4])
    }

    static func isn(_ rng: inout SplitMix64) -> UInt32 {
        // A quarter of streams start just below the 32-bit wrap.
        chance(&rng, 0.25) ? 0xFFFF_FFFF &- UInt32(rng.next() % 4000) : UInt32(truncatingIfNeeded: rng.next())
    }

    // MARK: - TCP scenarios

    /// `variant` bits: 0 = lastWins, 1 = tiny buffer cap (300 bytes),
    /// 2 = stream cap of 3.
    static func tcpScenarios() -> [Scenario] {
        (0..<48).map { index in
            var rng = SplitMix64(seed: 0x7C9_0000 + UInt64(index))
            let connections = random(&rng, 1...5)
            var lists: [[Data]] = []
            for c in 0..<connections {
                let ends = endpoints(c, &rng)
                let handshake = chance(&rng, 0.6)
                let request = randomBytes(&rng, count: random(&rng, 0...2500))
                let response = randomBytes(&rng, count: random(&rng, 0...2500))
                lists.append(
                    plan(request, ends: ends, toServer: true, isn: isn(&rng), rng: &rng, lossy: true,
                         handshake: handshake))
                if chance(&rng, 0.8) {
                    lists.append(
                        plan(response, ends: ends, toServer: false, isn: isn(&rng), rng: &rng, lossy: true,
                             handshake: handshake))
                }
            }
            return Scenario(name: "tcp/\(index)", steps: interleave(lists, rng: &rng), variant: index % 8)
        }
    }

    static func tcpConfiguration(_ variant: Int) -> TCPReassembler.Configuration {
        TCPReassembler.Configuration(
            maximumBufferedBytes: variant & 2 != 0 ? 300 : 4 << 20,
            streamTimeout: 60.0005,
            maximumStreams: variant & 4 != 0 ? 3 : 65_536,
            overlapPolicy: variant & 1 != 0 ? .lastWins : .firstWins)
    }

    // MARK: - HTTP scenarios

    static func httpMessage(_ rng: inout SplitMix64, request: Bool, last: Bool) -> [UInt8] {
        var head: String
        if request {
            head = ["GET", "POST", "PUT"][random(&rng, 0...2)] + " /p\(rng.next() % 1000) HTTP/1.1\r\nHost: h\(rng.next() % 9).example\r\n"
        } else {
            head = "HTTP/1.1 \([200, 201, 404][random(&rng, 0...2)]) OK\r\nServer: s\r\n"
        }
        for i in 0..<random(&rng, 0...3) { head += "X-H\(i): \(rng.next() % 100_000)\r\n" }
        let style = random(&rng, 0...(last && !request ? 4 : 3))
        let body = randomBytes(&rng, count: random(&rng, 0...900))
        switch style {
        case 0:
            return Array((head + "\r\n").utf8)
        case 1, 2:
            return Array((head + "Content-Length: \(body.count)\r\n\r\n").utf8) + body
        case 3:
            var out = Array((head + "Transfer-Encoding: chunked\r\n\r\n").utf8)
            var offset = 0
            while offset < body.count {
                let n = min(random(&rng, 1...300), body.count - offset)
                let ext = chance(&rng, 0.2) ? ";ext=1" : ""
                out += Array((String(n, radix: 16) + ext + "\r\n").utf8)
                out += body[offset..<(offset + n)]
                out += [0x0D, 0x0A]
                offset += n
            }
            out += Array("0\r\n".utf8)
            out += chance(&rng, 0.3) ? Array("X-Trailer: 1\r\n\r\n".utf8) : [0x0D, 0x0A]
            return out
        default:
            return Array((head + "\r\n").utf8) + body  // close-delimited
        }
    }

    /// `variant` bit 0: maximumBodyBytes = 100 (truncation).
    static func httpScenarios() -> [Scenario] {
        (0..<40).map { index in
            var rng = SplitMix64(seed: 0x4777_0000 + UInt64(index))
            var lists: [[Data]] = []
            for c in 0..<random(&rng, 1...3) {
                let ends = endpoints(c, &rng)
                let count = random(&rng, 1...5)
                var requests: [UInt8] = []
                var responses: [UInt8] = []
                for m in 0..<count {
                    requests += httpMessage(&rng, request: true, last: m == count - 1)
                    responses += httpMessage(&rng, request: false, last: m == count - 1)
                }
                if chance(&rng, 0.15) { requests = randomBytes(&rng, count: 400) }  // not HTTP
                let lossy = chance(&rng, 0.3)
                let handshake = chance(&rng, 0.5)
                lists.append(plan(requests, ends: ends, toServer: true, isn: isn(&rng), rng: &rng, lossy: lossy, handshake: handshake))
                lists.append(plan(responses, ends: ends, toServer: false, isn: isn(&rng), rng: &rng, lossy: lossy, handshake: handshake))
            }
            return Scenario(name: "http/\(index)", steps: interleave(lists, rng: &rng), variant: index % 2)
        }
    }

    // MARK: - TLS scenarios

    static func tlsFlight(_ rng: inout SplitMix64, client: Bool) -> [UInt8] {
        if client {
            let hello = TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody())
            if chance(&rng, 0.3) {
                // One handshake message split over two records.
                let cut = random(&rng, 1...(hello.count - 1))
                return TLSFixtures.record(type: 22, Array(hello[..<cut])) + TLSFixtures.record(type: 22, Array(hello[cut...]))
            }
            return TLSFixtures.record(type: 22, hello)
        }
        let serverHello = TLSFixtures.handshake(type: 2, TLSFixtures.serverHelloBody())
        let certificate = TLSFixtures.handshake(type: 11, TLSFixtures.certificateBody())
        var out: [UInt8]
        if chance(&rng, 0.3) {
            out = TLSFixtures.record(type: 22, serverHello + certificate)  // coalesced
        } else {
            out = TLSFixtures.record(type: 22, serverHello) + TLSFixtures.record(type: 22, certificate)
        }
        if chance(&rng, 0.3) { out += TLSFixtures.record(type: 23, randomBytes(&rng, count: 40)) }
        return out
    }

    /// `variant` bit 0: maximumHandshakeBytes = 600.
    static func tlsScenarios() -> [Scenario] {
        (0..<32).map { index in
            var rng = SplitMix64(seed: 0x7150_0000 + UInt64(index))
            var lists: [[Data]] = []
            for c in 0..<random(&rng, 1...3) {
                let ends = endpoints(c, &rng)
                var client = tlsFlight(&rng, client: true)
                let server = tlsFlight(&rng, client: false)
                if chance(&rng, 0.15) { client = randomBytes(&rng, count: 300) }  // not TLS
                let lossy = chance(&rng, 0.2)
                let handshake = chance(&rng, 0.5)
                lists.append(plan(client, ends: ends, toServer: true, isn: isn(&rng), rng: &rng, lossy: lossy, handshake: handshake))
                lists.append(plan(server, ends: ends, toServer: false, isn: isn(&rng), rng: &rng, lossy: lossy, handshake: handshake))
            }
            return Scenario(name: "tls/\(index)", steps: interleave(lists, rng: &rng), variant: index % 2)
        }
    }

    // MARK: - SSH scenarios

    static func kexInitPacket() -> [UInt8] {
        let lists = [
            "curve25519-sha256,ecdh-sha2-nistp256", "rsa-sha2-512,ssh-ed25519",
            "chacha20-poly1305@openssh.com,aes128-ctr", "chacha20-poly1305@openssh.com,aes128-ctr",
            "umac-64-etm@openssh.com,hmac-sha2-256", "umac-64-etm@openssh.com,hmac-sha2-256",
            "none,zlib@openssh.com", "none,zlib@openssh.com", "", "",
        ]
        var payload: [UInt8] = [20] + [UInt8](repeating: 0xAB, count: 16)
        for list in lists {
            let b = Array(list.utf8)
            payload += [UInt8(b.count >> 24), UInt8((b.count >> 16) & 0xFF), UInt8((b.count >> 8) & 0xFF), UInt8(b.count & 0xFF)]
            payload += b
        }
        payload += [0, 0, 0, 0, 0]
        let padding = 4
        let length = payload.count + padding + 1
        var packet: [UInt8] = [UInt8(length >> 24), UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF), UInt8(padding)]
        packet += payload
        packet += [UInt8](repeating: 0, count: padding)
        return packet
    }

    /// `variant` bit 0: maximumHandshakeBytes = 200.
    static func sshScenarios() -> [Scenario] {
        (0..<24).map { index in
            var rng = SplitMix64(seed: 0x5540_0000 + UInt64(index))
            var lists: [[Data]] = []
            for c in 0..<random(&rng, 1...3) {
                let ends = endpoints(c, &rng)
                func side(_ software: String) -> [UInt8] {
                    var bytes: [UInt8] = []
                    if chance(&rng, 0.3) { bytes += Array("Welcome notice\r\n".utf8) }
                    bytes += Array("SSH-2.0-\(software)\r\n".utf8)
                    if chance(&rng, 0.8) { bytes += kexInitPacket() }
                    if chance(&rng, 0.1) { bytes = randomBytes(&rng, count: 200) }  // not SSH
                    return bytes
                }
                let client = side("OpenSSH_9.6p1")
                let server = side("OpenSSH_8.\(c)")
                let lossy = chance(&rng, 0.2)
                lists.append(plan(client, ends: ends, toServer: true, isn: isn(&rng), rng: &rng, lossy: lossy, handshake: true))
                lists.append(plan(server, ends: ends, toServer: false, isn: isn(&rng), rng: &rng, lossy: lossy, handshake: true))
            }
            return Scenario(name: "ssh/\(index)", steps: interleave(lists, rng: &rng), variant: index % 2)
        }
    }

    // MARK: - IP fragment scenarios

    /// `variant`: bits 0–1 = overlap policy (firstWins, lastWins, bsd,
    /// linux); bit 2 = maximumDatagrams 2; bit 3 = maximumFragmentsPerDatagram 3.
    static func fragmentScenarios() -> [Scenario] {
        (0..<64).map { index in
            var rng = SplitMix64(seed: 0xF7A6_0000 + UInt64(index))
            var lists: [[Data]] = []
            var families: [Bool] = []
            for d in 0..<random(&rng, 1...5) {
                let isIPv6 = chance(&rng, 0.35)
                // A UDP datagram (8-byte header + random payload).
                let payloadLength = random(&rng, 8...1500)
                let udpLength = 8 + payloadLength
                var inner: [UInt8] = [0x30, 0x39, 0x00, 0x35, UInt8(udpLength >> 8), UInt8(udpLength & 0xFF), 0, 0]
                inner += randomBytes(&rng, count: payloadLength)
                // Cut on 8-byte boundaries.
                var pieces: [(offset: Int, bytes: [UInt8], more: Bool)] = []
                var offset = 0
                while offset < inner.count {
                    var length = min(random(&rng, 1...60) * 8, inner.count - offset)
                    if offset + length < inner.count { length -= length % 8 }
                    if length == 0 { length = min(8, inner.count - offset) }
                    pieces.append((offset, Array(inner[offset..<(offset + length)]), offset + length < inner.count))
                    offset += length
                }
                var plan: [(offset: Int, bytes: [UInt8], more: Bool)] = []
                for piece in pieces {
                    if chance(&rng, 0.05) { continue }  // lost fragment
                    plan.append(piece)
                    if chance(&rng, 0.1) { plan.append(piece) }  // duplicate
                    if chance(&rng, 0.15) {
                        // Conflicting overlap at an 8-byte boundary.
                        let start = random(&rng, 0...((inner.count - 1) / 8)) * 8
                        let end = min(inner.count, start + random(&rng, 1...40) * 8)
                        plan.append((start, inner[start..<end].map { $0 ^ 0x5A }, end < inner.count))
                    }
                }
                for i in stride(from: plan.count - 1, to: 0, by: -1) where chance(&rng, 0.3) {
                    plan.swapAt(i, random(&rng, 0...i))
                }
                let id = UInt32(index * 16 + d)
                let list: [Data] = plan.map { piece in
                    isIPv6
                        ? FragmentBuilder.ipv6Fragment(offset: piece.offset, more: piece.more, payload: piece.bytes, id: id)
                        : FragmentBuilder.ipv4Fragment(offset: piece.offset, more: piece.more, payload: piece.bytes, id: UInt16(id))
                }
                if chance(&rng, 0.3) {
                    // An unfragmented packet interleaved with the fragments.
                    lists.append([Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)])
                    families.append(false)
                }
                lists.append(list)
                families.append(isIPv6)
            }
            let steps = interleave(
                lists, rng: &rng, flushChance: 0, idleJump: 0.03, jumpSeconds: 31, isIPv6: families)
            return Scenario(name: "frag/\(index)", steps: steps, variant: index % 16)
        }
    }

    static func fragmentConfiguration(_ variant: Int) -> IPDefragmenter.Configuration {
        let policies: [IPDefragmenter.OverlapPolicy] = [.firstWins, .lastWins, .bsd, .linux]
        return IPDefragmenter.Configuration(
            maximumDatagramBytes: 65_535,
            maximumFragmentsPerDatagram: variant & 8 != 0 ? 3 : 1024,
            reassemblyTimeout: 30.0005,
            maximumDatagrams: variant & 4 != 0 ? 2 : 4096,
            overlapPolicy: policies[variant & 3])
    }

    // MARK: - Transcript lines

    static func line(_ d: TCPSegmentDelivery) -> String {
        "\(d.stream) \(d.sequenceNumber) g\(d.gapLength) e\(d.isEnd ? 1 : 0) \(digest(d.data))"
    }

    static func line(_ e: TCPConnectionEvent, detailed: Bool) -> String {
        var text = "\(e.stream) \(e.sequenceNumber) g\(e.gapLength) e\(e.isEnd ? 1 : 0) \(digest(e.data)) \(e.connection)"
        // Direction and connection-closed flags of flush/close events depended
        // on dictionary order before Task 4, so they are recorded for
        // per-packet events only.
        if detailed { text += " \(e.direction) c\(e.isConnectionClosed ? 1 : 0)" }
        return text
    }

    static func line(_ e: HTTPStreamEvent) -> String {
        let m = e.message
        return "\(e.stream) \(m.kind) h\(m.headerLength) \(m.bodyFraming) \(digest(m.rawHeaderBlock)) "
            + "\(m.anomalies) b\(digest(e.body)) o\(e.bodyBytesObserved) t\(e.bodyTruncated ? 1 : 0)"
    }

    static func line(_ e: TLSHandshakeEvent) -> String {
        let tls = e.tls
        let cn = tls.certificates.first?.subject.commonName ?? "-"
        let hello = tls.clientHello.map { "\($0.ja3) \($0.serverName ?? "-")" } ?? "-"
        let server = tls.serverHello.map { "\($0.cipherSuite) \($0.negotiatedVersion)" } ?? "-"
        return "\(e.stream) \(e.discovery) r\(tls.records.count) t\(tls.isTruncated ? 1 : 0) "
            + "n\(tls.consumedBytes) \(hello) \(server) c\(tls.certificates.count) \(cn)"
    }

    static func line(_ e: SSHStreamEvent) -> String {
        switch e.discovery {
        case .identification(let id):
            return "\(e.stream) id \(id.raw) \(id.bytesConsumed)"
        case .kexInit(let kex):
            return "\(e.stream) kex \(kex.hassh) \(kex.kexAlgorithms.joined(separator: ","))"
        }
    }

    /// Stable sort by stream: flush/close results have no cross-stream order.
    static func canonical<T>(_ items: [T], stream: (T) -> TCPStreamKey) -> [T] {
        items.enumerated()
            .sorted { lhs, rhs in
                let l = stream(lhs.element).description
                let r = stream(rhs.element).description
                return l == r ? lhs.offset < rhs.offset : l < r
            }
            .map(\.element)
    }

    static func stepLabel(_ step: Step, _ index: Int) -> String {
        switch step {
        case .packet: return "p\(index)"
        case .flush(let force, _): return "f\(index)\(force ? "!" : "")"
        case .close: return "c\(index)"
        }
    }

    /// Joins a scenario transcript into one golden line: name, transcript line
    /// count, and FNV-1a of the transcript.
    static func goldenLine(_ name: String, _ transcript: [String]) -> String {
        "\(name) \(transcript.count) \(fnv(Array(transcript.joined(separator: "\n").utf8)))"
    }
}
