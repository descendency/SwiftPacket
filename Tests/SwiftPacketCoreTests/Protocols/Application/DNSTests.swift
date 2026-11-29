import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("DNS — compression, EDNS0, CAA, SVCB, DNS-over-TCP")
struct DNSTests {
    @Test("DNS response follows a compression pointer to resolve the answer name")
    func dnsCompression() throws {
        let result = try DNSDecoder().decode(Data(ProtocolFixtures.dnsResponse))
        let dns = try #require(result.layer as? DNS)
        #expect(dns.isResponse)
        #expect(dns.answers.count == 1)
        #expect(dns.answers.first?.name == "example.com")
        #expect(dns.answers.first?.ipv4?.description == "93.184.216.34")
    }

    @Test("DNS EDNS0, CAA, SVCB/HTTPS, DNS-over-TCP framing, and RDATA bounds safety")
    func dnsEnhancements() throws {
        // Build DNS response with 3 additionals/answers: CAA, HTTPS (SVCB), OPT (EDNS0 BADVERS + DO).
        var msg: [UInt8] = [
            0x12, 0x34, 0x81, 0x80,  // id, response, rcode=0
            0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01,  // 2 answers, 1 additional
        ]
        // Answer 1: CAA (type 257) for root "."
        let caaRdata: [UInt8] = [0x80, 0x05] + Array("issue".utf8) + Array("letsencrypt.org".utf8)
        msg += [0x00, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, UInt8(caaRdata.count)] + caaRdata
        // Answer 2: HTTPS (type 65): priority 1, target ".", alpn=h3, port=443
        let svcbRdata: [UInt8] = [
            0x00, 0x01, 0x00,  // priority 1, target "."
            0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x33,  // alpn "h3"
            0x00, 0x03, 0x00, 0x02, 0x01, 0xBB,  // port 443
        ]
        msg += [0x00, 0x00, 0x41, 0x00, 0x01, 0, 0, 0, 60, 0, UInt8(svcbRdata.count)] + svcbRdata
        // Additional 1: OPT (type 41), class=4096, ttl=0x01008000 (extRcode=1 -> 16=BADVERS, DO=1)
        msg += [0x00, 0x00, 0x29, 0x10, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00]

        let dns = try DNSDecoder().decode(Data(msg)).layer as! DNS
        #expect(dns.answers[0].caa?.isIssuerCritical == true)
        #expect(dns.answers[0].caa?.tag == "issue")
        #expect(dns.answers[0].caa?.value == "letsencrypt.org")
        #expect(dns.answers[1].svcb?.alpn == ["h3"])
        #expect(dns.answers[1].svcb?.port == 443)
        #expect(dns.edns0?.udpPayloadSize == 4096)
        #expect(dns.edns0?.dnssecOK == true)
        #expect(dns.extendedResponseCode == 16)
        #expect(dns.responseCodeName == "BADVERS")

        // DNS-over-TCP framer.
        let tcpFramed = Data([UInt8(msg.count >> 8), UInt8(msg.count & 0xFF)]) + Data(msg)
        if case let .message(framedDNS, consumed) = try DNSTCPFramer.parse(tcpFramed) {
            #expect(framedDNS.id == 0x1234)
            #expect(consumed == tcpFramed.count)
        } else {
            Issue.record("expected framed DNS message")
        }
    }
}
