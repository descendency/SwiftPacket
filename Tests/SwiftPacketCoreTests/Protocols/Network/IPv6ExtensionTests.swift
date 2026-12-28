import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IPv6 extension headers and IP-in-IP")
struct IPv6ExtensionTests {
    @Test("IPv6 extension headers (Hop-by-Hop → MLDv2 ICMPv6) and IP-in-IP / 6in4 decode cleanly")
    func ipv6ExtensionsAndIPinIP() throws {
        let v6Src = IPv6Address(string: "fe80::1")!
        let v6Dst = IPv6Address(string: "ff02::16")!
        let bytes = try serializeLayers([
            IPv6(nextHeader: .hopByHop, sourceAddress: v6Src, destinationAddress: v6Dst),
            IPv6HopByHop(nextHeader: .icmpv6, options: Data([5, 2, 0, 0, 1, 0])),  // Router Alert
            ICMPv6(type: 143, code: 0),
            Payload(Data([0, 0, 0, 0])),
        ])
        let pkt = Packet.decode(bytes, startingAt: .ipv6, using: .standard)
        #expect(pkt.summary == "IPv6 | IPv6HopByHop | ICMPv6 | Payload")
        #expect(pkt.ipProtocol == .icmpv6)
        #expect(pkt.layer(ICMPv6.self)?.typeName == "MulticastListenerReportV2")

        // 6in4 (IPv4 protocol 41 → IPv6).
        let sixInFour = try serializeLayers([
            IPv4(proto: .ipv6, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
            IPv6(nextHeader: .noNextHeader, sourceAddress: v6Src, destinationAddress: v6Dst),
        ])
        // Append 6 bytes of Ethernet padding: IPv6 payloadLength == 0 must strip it!
        let padded = sixInFour + Data(repeating: 0, count: 6)
        let p6in4 = Packet.decode(padded, startingAt: .ipv4, using: .standard)
        #expect(p6in4.summary == "IPv4 | IPv6")
        #expect(p6in4.layer(IPv6.self)?.payload.isEmpty == true)
    }

    @Test("an atomic fragment decodes on into its transport; a real first fragment does not")
    func atomicFragment() throws {
        func decode(moreFragments: Bool) throws -> Packet {
            let wire = try serializeLayers([
                IPv6(nextHeader: .fragment, sourceAddress: .loopback, destinationAddress: .loopback),
                IPv6Fragment(nextHeader: .udp, fragmentOffset: 0, moreFragments: moreFragments, identification: 9),
                UDP(sourcePort: 1000, destinationPort: 2000), Payload(Data("abcd".utf8)),
            ])
            return Packet.decode(wire, startingAt: .ipv6, using: .standard)
        }
        let atomic = try decode(moreFragments: false)
        #expect(atomic.summary == "IPv6 | IPv6Fragment | UDP | Payload")
        #expect(atomic.isTransportChecksumValid == true)
        #expect(try decode(moreFragments: true).summary == "IPv6 | IPv6Fragment | Payload")
    }

    @Test("options too long for an extension header throw instead of trapping")
    func oversizeOptions() throws {
        let field = "header extension length"
        #expect(throws: SerializationError.valueTooLarge(.ipv6HopByHop, field: field)) {
            try serializeLayers([IPv6HopByHop(nextHeader: .udp, options: Data(count: 2_047))])
        }
        #expect(throws: SerializationError.valueTooLarge(.ipv6DestinationOptions, field: field)) {
            try serializeLayers([IPv6DestinationOptions(nextHeader: .udp, options: Data(count: 2_047))])
        }
        #expect(throws: SerializationError.valueTooLarge(.ipv6Routing, field: field)) {
            try serializeLayers([
                IPv6Routing(nextHeader: .udp, routingType: 0, segmentsLeft: 0, routingData: Data(count: 2_045))
            ])
        }
        #expect(try serializeLayers([IPv6HopByHop(nextHeader: .udp, options: Data(count: 2_046))]).count == 2_048)
    }
}
