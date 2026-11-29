import Foundation
import Testing
import SwiftPacketCapture
@testable import SwiftPacketCore
import SwiftPacketReassembly

@Suite("StackDecoder fast slots with tunnels, SLL2, and defragmentation pre-checks")
struct StackDecoderIntegrationTests {
    @Test("SP-17, SP-18, SP-19: LinuxSLL2, Q-in-Q non-boxing fast slots, outer tunnel IP retention, and IPProtocol encap")
    func fastSlotsAndOuterTunnelRetention() throws {
        #expect(IPProtocol.ipv4Encap == .ipv4 && IPProtocol.ipv4Encap.rawValue == 4)
        #expect(IPProtocol.ipv6Encap == .ipv6 && IPProtocol.ipv6Encap.rawValue == 41)

        let decoder = StackDecoder()
        var stack = DecodedStack()

        // Q-in-Q (double VLAN) -> zero boxing in overflow!
        let qinqData = try serializeLayers([
            Ethernet(destination: .broadcast, source: .zero, etherType: .qinq),
            Dot1Q(vlanID: 100, etherType: .vlan),
            Dot1Q(vlanID: 200, etherType: .ipv4),
            IPv4(ttl: 64, proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1234, destinationPort: 53),
        ])
        decoder.decode(qinqData, startingAt: .ethernet, into: &stack)
        #expect(stack.vlan?.vlanID == 100)
        #expect(stack.innerVLAN?.vlanID == 200)
        #expect(stack.vlans.map(\.vlanID) == [100, 200])
        #expect(stack.overflow.isEmpty)  // Zero boxed layers!

        // Linux SLL2 (DLT 276) fast slot
        var sll2 = Data([0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x06,
                         0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x00])
        sll2.append(try serializeLayers([
            IPv4(ttl: 64, proto: .icmp, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
            ICMPv4(type: 8, code: 0),
        ]))
        let sll2Cap = CapturedPacket(
            data: sll2,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 0), captureLength: sll2.count, originalLength: sll2.count),
            linkType: .linuxSLL2)
        decoder.decode(sll2Cap, into: &stack)
        #expect(stack.linuxSLL2?.interfaceIndex == 5)
        #expect(stack.linuxSLL2?.address == Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]))
        #expect(stack.overflow.isEmpty)
        #expect(IPDefragmenter.mayBeFragment(sll2Cap) == false)

        // SP-18: VXLAN tunnel retains outer IPv4 alongside inner IPv6 while isolating L4
        let outerSrc = IPv4Address(172, 16, 0, 1)
        let outerDst = IPv4Address(172, 16, 0, 2)
        let innerSrc = try #require(IPv6Address(string: "2001:db8::10"))
        let innerDst = try #require(IPv6Address(string: "2001:db8::20"))
        let vxlanFrame = try serializeLayers([
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
            IPv4(ttl: 55, proto: .udp, sourceAddress: outerSrc, destinationAddress: outerDst),
            UDP(sourcePort: 50000, destinationPort: 4789),
            VXLAN(vni: 777),
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv6),
            IPv6(nextHeader: .tcp, hopLimit: 64, sourceAddress: innerSrc, destinationAddress: innerDst),
            TCP(sourcePort: 44444, destinationPort: 443, flags: [.syn]),
        ])
        decoder.decode(vxlanFrame, startingAt: .ethernet, into: &stack)
        #expect(stack.isTunneled == true)
        #expect(stack.outerIPv4?.sourceAddress == outerSrc)
        #expect(stack.outerIPv4?.destinationAddress == outerDst)
        #expect(stack.outerIPTTL == 55)
        #expect(stack.isOuterNetworkChecksumValid == true)
        #expect(stack.ipv4 == nil)
        #expect(stack.ipv6?.sourceAddress == innerSrc)
        #expect(stack.udp == nil)  // DONE-01 outer L4 isolation preserved!
        #expect(stack.tcp?.destinationPort == 443)
    }
}
