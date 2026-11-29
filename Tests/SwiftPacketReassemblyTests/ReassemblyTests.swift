import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

@Suite("IP defragmentation")
struct IPDefragmentationTests {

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
}
