import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

@Suite("IP defragmentation")
struct IPDefragmentationTests: PrivateAddresses {

    @Test("a two-fragment IPv4 datagram reassembles and re-decodes")
    func ipv4TwoFragments() async {
        let inner = FragmentBuilder.innerUDP  // 37 bytes
        let first = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(inner[0..<16]))
        let second = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(inner[16...]))

        let defrag = IPDefragmenter()
        let r1 = await defrag.process(Packet.decode(first, startingAt: .ipv4, using: .standard))
        // First fragment alone is incomplete.
        if case .incomplete = r1 {} else { Issue.record("expected incomplete, got \(r1)") }

        let r2 = await defrag.process(Packet.decode(second, startingAt: .ipv4, using: .standard))
        guard case .reassembled(let packet) = r2 else {
            Issue.record("expected reassembled, got \(r2)")
            return
        }
        #expect(packet.summary == "IPv4 | UDP | DNS")
        #expect(packet.layer(UDP.self)?.destinationPort == 53)
        #expect(packet.layer(DNS.self)?.questions.first?.name == "example.com")
        #expect(packet.layer(IPv4.self)?.moreFragments == false)
        let pending = await defrag.pendingCount
        #expect(pending == 0)
    }

    @Test("fragments arriving out of order still reassemble")
    func ipv4OutOfOrder() async {
        let inner = FragmentBuilder.innerUDP
        let first = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(inner[0..<16]))
        let second = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(inner[16...]))

        let defrag = IPDefragmenter()
        // Last fragment first.
        _ = await defrag.process(Packet.decode(second, startingAt: .ipv4, using: .standard))
        let result = await defrag.process(Packet.decode(first, startingAt: .ipv4, using: .standard))
        #expect(result.packet?.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("a non-fragmented packet passes straight through")
    func passThrough() async {
        let whole = Data(
            ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        let defrag = IPDefragmenter()
        let result = await defrag.process(Packet.decode(whole, startingAt: .ipv4, using: .standard))
        guard case .passThrough = result else {
            Issue.record("expected passThrough, got \(result)")
            return
        }
    }

    @Test("overlapping fragments resolve first-fragment-wins")
    func overlap() async {
        let inner = FragmentBuilder.innerUDP
        let first = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(inner[0..<24]))
        // Overlapping second fragment: starts at offset 16 but with corrupt
        // bytes in the 16..<24 overlap; the first fragment's bytes must win.
        var tail = Array(inner[16...])
        tail[0] = 0xFF  // corruption inside the overlap region
        tail[1] = 0xFF
        let second = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: tail)

        let defrag = IPDefragmenter()
        _ = await defrag.process(Packet.decode(first, startingAt: .ipv4, using: .standard))
        let result = await defrag.process(Packet.decode(second, startingAt: .ipv4, using: .standard))
        // The DNS name is intact because the first fragment's overlap bytes won.
        #expect(result.packet?.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("a two-fragment IPv6 datagram reassembles and re-decodes")
    func ipv6TwoFragments() async {
        let inner = FragmentBuilder.innerUDP
        let first = FragmentBuilder.ipv6Fragment(offset: 0, more: true, payload: Array(inner[0..<16]))
        let second = FragmentBuilder.ipv6Fragment(offset: 16, more: false, payload: Array(inner[16...]))

        let defrag = IPDefragmenter()
        // Confirm the fragment header decodes as its own layer.
        let firstPacket = Packet.decode(first, startingAt: .ipv6, using: .standard)
        #expect(firstPacket.layer(IPv6Fragment.self)?.moreFragments == true)
        #expect(firstPacket.layer(IPv6Fragment.self)?.nextHeader == .udp)

        _ = await defrag.process(firstPacket)
        let result = await defrag.process(Packet.decode(second, startingAt: .ipv6, using: .standard))
        guard case .reassembled(let packet) = result else {
            Issue.record("expected reassembled, got \(result)")
            return
        }
        #expect(packet.summary == "IPv6 | UDP | DNS")
        #expect(packet.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("garbage fragments never trap the defragmenter")
    func robustness() async {
        let defrag = IPDefragmenter()
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            let count = Int.random(in: 20...60, using: &generator)
            var bytes = [UInt8](repeating: 0, count: count)
            for index in bytes.indices { bytes[index] = UInt8.random(in: .min ... .max, using: &generator) }
            bytes[0] = 0x45  // look like IPv4
            bytes[6] = 0x20  // MF set → treated as a fragment
            _ = await defrag.process(Packet.decode(Data(bytes), startingAt: .ipv4, using: .standard))
        }
    }

    @Test("IPDefragmenter safely rejects oversized reassembled datagrams and honors deterministic timestamps")
    func defragSafetyAndTimeouts() async {
        let defrag = IPDefragmenter(
            configuration: .init(maximumDatagramBytes: 65_535, reassemblyTimeout: 10))
        let t0 = Date(timeIntervalSince1970: 1000)

        // Fragment 1 at offset 0 (size 65528 would exceed 65535 when +20 header is added).
        let hugeFirst = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0xAA, count: 65_512), id: 0x9999)
        let hugeLast = FragmentBuilder.ipv4Fragment(
            offset: 65_512, more: false, payload: [UInt8](repeating: 0xBB, count: 20), id: 0x9999)
        _ = await defrag.process(Packet.decode(hugeFirst, startingAt: .ipv4, using: .standard), now: t0)
        // Must not trap with UInt8 overflow (65532 payload + 20 header = 65552 > 65535).
        let res = await defrag.process(
            Packet.decode(hugeLast, startingAt: .ipv4, using: .standard), now: t0)
        if case .incomplete = res {} else { Issue.record("expected incomplete/dropped for >65535 total") }

        // Deterministic eviction via `now:`.
        let frag = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: [UInt8](repeating: 1, count: 8), id: 0x1111)
        _ = await defrag.process(Packet.decode(frag, startingAt: .ipv4, using: .standard), now: t0)
        #expect(await defrag.pendingCount == 1)
        let whole = Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        _ = await defrag.process(
            Packet.decode(whole, startingAt: .ipv4, using: .standard),
            now: t0.addingTimeInterval(30))
        #expect(await defrag.pendingCount == 0)
    }

    @Test("IPDefragmenter OverlapPolicy resolves firstWins, lastWins, bsd, and linux distinctly")
    func ipDefragOverlapPolicies() async throws {
        // Test 1: Arrival order — frag1 at offset 8 (len 16, 'B'), frag2 at offset 0 (len 16, 'A').
        // Total length 24 bytes:
        //   firstWins: [0..8]='A', [8..24]='B'
        //   lastWins:  [0..16]='A', [16..24]='B'
        //   bsd:       offset 0 < offset 8 -> [0..16]='A', [16..24]='B'
        let fragAt8 = FragmentBuilder.ipv4Fragment(
            offset: 8, more: false, payload: [UInt8](repeating: 0x42, count: 16))
        let fragAt0 = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0x41, count: 16))

        func run(_ policy: IPDefragmenter.OverlapPolicy, _ frags: [Data]) async throws -> Data {
            let defrag = IPDefragmenter(configuration: .init(overlapPolicy: policy))
            var result: DefragmentationResult = .incomplete
            for f in frags {
                result = await defrag.process(Packet.decode(f, startingAt: .ipv4, using: .standard))
            }
            let pkt = try #require(result.packet)
            return try #require(pkt.layer(IPv4.self)?.payload)
        }

        let firstRes = try await run(.firstWins, [fragAt8, fragAt0])
        #expect(firstRes == Data([UInt8](repeating: 0x41, count: 8) + [UInt8](repeating: 0x42, count: 16)))

        let lastRes = try await run(.lastWins, [fragAt8, fragAt0])
        #expect(lastRes == Data([UInt8](repeating: 0x41, count: 16) + [UInt8](repeating: 0x42, count: 8)))

        let bsdRes = try await run(.bsd, [fragAt8, fragAt0])
        #expect(bsdRes == Data([UInt8](repeating: 0x41, count: 16) + [UInt8](repeating: 0x42, count: 8)))

        // Test 2: Same offset (offset 0) arriving twice — BSD keeps earlier, Linux keeps later.
        let frag0Early = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0x41, count: 8))
        let frag0Late = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0x43, count: 8))
        let tail = FragmentBuilder.ipv4Fragment(
            offset: 8, more: false, payload: [UInt8](repeating: 0x44, count: 8))

        let bsdTie = try await run(.bsd, [frag0Early, frag0Late, tail])
        #expect(bsdTie == Data([UInt8](repeating: 0x41, count: 8) + [UInt8](repeating: 0x44, count: 8)))

        let linuxTie = try await run(.linux, [frag0Early, frag0Late, tail])
        #expect(linuxTie == Data([UInt8](repeating: 0x43, count: 8) + [UInt8](repeating: 0x44, count: 8)))
    }

    @Test("IPDefragmenter.mayBeFragment filters unfragmented packets across Ethernet, VLAN, Raw, Loopback, and SLL")
    func mayBeFragmentPreCheck() throws {
        func cap(_ data: Data, _ linkType: LinkType) -> CapturedPacket {
            CapturedPacket(
                data: data,
                info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 0), captureLength: data.count, originalLength: data.count),
                linkType: linkType)
        }

        let normalEth = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
             IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(normalEth, .ethernet)) == false)

        let fragEth = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
             IPv4(moreFragments: true, proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(fragEth, .ethernet)) == true)

        let vlanNormal = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .vlan),
             Dot1Q(vlanID: 10, etherType: .ipv4),
             IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             TCP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(vlanNormal, .ethernet)) == false)

        let rawNormal = try serializeLayers(
            [IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(rawNormal, .raw)) == false)

        let rawFrag = try serializeLayers(
            [IPv4(fragmentOffset: 4, proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             Payload(Data([1, 2, 3, 4]))],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(rawFrag, .raw)) == true)

        let v6Normal = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv6),
             IPv6(nextHeader: .tcp, sourceAddress: IPv6Address(string: "::1")!, destinationAddress: IPv6Address(string: "::2")!),
             TCP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(v6Normal, .ethernet)) == false)

        let v6Frag = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv6),
             IPv6(nextHeader: IPProtocol(rawValue: 44), sourceAddress: IPv6Address(string: "::1")!, destinationAddress: IPv6Address(string: "::2")!),
             IPv6Fragment(nextHeader: .udp, fragmentOffset: 0, moreFragments: true, identification: 1)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(v6Frag, .ethernet)) == true)

        let arpFrame = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .arp),
             ARP(operation: .request, senderMAC: Self.macA, senderIPv4: Self.ipA, targetMAC: Self.macB, targetIPv4: Self.ipB)])
        #expect(IPDefragmenter.mayBeFragment(cap(arpFrame, .ethernet)) == false)
    }
}

@Suite("IPDefragmenter CapturedPacket round-trip")
struct DefragCapturedTests {
    @Test("reassembly yields a CapturedPacket that re-decodes through the pipeline")
    func capturedRoundTrip() async throws {
        let inner = ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery  // 37 bytes
        let first = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: Array(inner[0..<16]))
        let second = FragmentBuilder.ipv4Fragment(offset: 16, more: false, payload: Array(inner[16...]))

        func captured(_ data: Data) -> CapturedPacket {
            CapturedPacket(
                data: data,
                info: CaptureInfo(timestamp: .init(timeIntervalSince1970: 1000), captureLength: data.count, originalLength: data.count),
                linkType: .raw)
        }

        let defrag = IPDefragmenter()
        let r1 = await defrag.process(captured(first))
        #expect(r1.captured == nil)  // incomplete

        let r2 = await defrag.process(captured(second))
        let reassembled = try #require(r2.captured)
        #expect(reassembled.linkType == .raw)
        #expect(reassembled.info.timestamp == Date(timeIntervalSince1970: 1000))
        // The reassembled CapturedPacket decodes end-to-end.
        let packet = reassembled.decoded(using: .standard)
        #expect(packet.summary == "IPv4 | UDP | DNS")
        #expect(packet.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("a non-fragment passes through unchanged")
    func passThrough() async {
        let whole = Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        let captured = CapturedPacket(
            data: whole,
            info: CaptureInfo(timestamp: .init(timeIntervalSince1970: 0), captureLength: whole.count, originalLength: whole.count),
            linkType: .raw)
        let result = await IPDefragmenter().process(captured)
        #expect(result.captured?.data == whole)
    }
}
