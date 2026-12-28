import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("L2TP")
struct L2TPTests: DocumentationAddresses {
    @Test("L2TP over UDP 1701 chains data packets to PPP and inner IPv4")
    func l2tpRoundTrip() throws {
        let outerIP = IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let outerUDP = UDP(sourcePort: 1701, destinationPort: 1701)
        let l2tp = L2TP(
            isControl: false,
            tunnelID: 42,
            sessionID: 99,
            ns: 7,
            nr: 3)
        let ppp = PPP(protocolNumber: 0x0021)  // IPv4
        let innerIP = IPv4(
            proto: .icmp,
            sourceAddress: IPv4Address(10, 1, 1, 1),
            destinationAddress: IPv4Address(10, 1, 1, 2))
        let icmp = ICMPv4(type: 8, code: 0, restOfHeader: 0x0001_0002)

        let wire = try serializeLayers(
            [outerIP, outerUDP, l2tp, ppp, innerIP, icmp],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let decodedL2TP = try #require(packet.layer(L2TP.self))
        #expect(!decodedL2TP.isControl)
        #expect(decodedL2TP.tunnelID == 42)
        #expect(decodedL2TP.sessionID == 99)
        #expect(decodedL2TP.ns == 7)
        #expect(decodedL2TP.nr == 3)
        #expect(packet.layer(PPP.self)?.protocolNumber == 0x0021)
        #expect(packet.layer(ICMPv4.self)?.type == 8)
    }

    @Test("L2TPv3, which has a different header, is not decoded as version 2")
    func version3() {
        // RFC 3931 §4.1.2.1: version 3, reserved bits, 32-bit session id.
        let wire = Data([0, 3, 0, 0, 0, 0, 0x12, 0x34, 0xFF, 0x03, 0, 0x21, 0x45, 0, 0, 20])
        let packet = Packet.decode(wire, startingAt: .l2tp, using: .standard)
        #expect(packet.layer(L2TP.self) == nil)
        #expect(!packet.contains(.ppp))
        #expect(packet.decodeFailure != nil)
    }
}
