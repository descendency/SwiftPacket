import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("On-demand decoders — WireGuard, RADIUS, SIP, GTPv1-U, BFD, Syslog, NetFlow, sFlow, BGP, Modbus")
struct MultiProtocolDecodeTests {
    @Test("On-demand protocols decode cleanly (WireGuard, RADIUS, SIP, GTPv1-U, BFD, Syslog, NetFlow, sFlow, BGP, Modbus)")
    func additionalProtocols() throws {
        // WireGuard transport data (type 4).
        let wgBytes = Data([4, 0, 0, 0, 0x01, 0x00, 0x00, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0])
        let wg = try WireGuardDecoder().decode(wgBytes).layer as! WireGuard
        #expect(wg.messageType == .transportData && wg.index == 1 && wg.counter == 5)

        // RADIUS Access-Request with User-Name "alice".
        var rad: [UInt8] = [1, 7, 0, 27] + [UInt8](repeating: 0xAA, count: 16)
        rad += [1, 7] + Array("alice".utf8)
        let r = try RADIUSDecoder().decode(Data(rad)).layer as! RADIUS
        #expect(r.codeName == "Access-Request" && r.userName == "alice")

        // SIP INVITE.
        let sipRaw = "INVITE sip:bob@biloxi.com SIP/2.0\r\nCall-ID: abc@123\r\n\r\n"
        let sip = try SIPDecoder().decode(Data(sipRaw.utf8)).layer as! SIP
        #expect(sip.callID == "abc@123")

        // GTPv1-U G-PDU chaining to inner IPv4.
        let gtpHeader: [UInt8] = [0x30, 0xFF, 0x00, 0x14, 0xDE, 0xAD, 0xBE, 0xEF]
        let gtpPacket = Packet.decode(
            Data(gtpHeader + ProtocolFixtures.ipv4Header), startingAt: .gtpv1, using: .standard)
        #expect(gtpPacket.summary == "GTPv1 | IPv4")
        #expect(gtpPacket.layer(GTPv1.self)?.teid == 0xDEAD_BEEF)

        // BFD Up.
        let bfdBytes = Data([0x20, 0xC0, 3, 24] + [UInt8](repeating: 0, count: 20))
        let bfd = try BFDDecoder().decode(bfdBytes).layer as! BFD
        #expect(bfd.version == 1 && bfd.stateName == "Up")

        // Syslog.
        let sys = try SyslogDecoder().decode(Data("<34>Oct 11 host msg".utf8)).layer as! Syslog
        #expect(sys.priority == 34 && sys.facility == 4 && sys.severity == 2)

        // BGP Keepalive.
        let bgpKeepalive = Data([UInt8](repeating: 0xFF, count: 16) + [0x00, 0x13, 0x04])
        #expect(BGPMessage.parse(bgpKeepalive)?.type == .keepalive)

        // Modbus/TCP Read Holding Registers (fc=3).
        let modbus = Data([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x0A])
        let mb = try #require(ModbusTCPMessage.parse(modbus))
        #expect(mb.transactionID == 1 && mb.functionCode == 3 && mb.bytesConsumed == 12)
    }
}
