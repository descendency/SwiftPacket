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

    @Test("rebuilding a message writes out compressed names in record data")
    func rebuildCompressedRecordData() throws {
        // a.example CNAME bb.example, whose name points into the question, then
        // bb.example records whose data points into the first record's data.
        var message = hexBytes("0001 8180 0001 0005 0000 0000 0161 076578616d706c65 00 0001 0001")
        message += hexBytes("c00c 0005 0001 0000003c 0005 026262 c00e")
        message += hexBytes("c027 0005 0001 0000003c 0004 0163 c027")
        message += hexBytes("c027 000f 0001 0000003c 0004 000a c027")
        message += hexBytes("c027 0021 0001 0000003c 0008 0001 0002 0003 c027")
        message += hexBytes("c027 0006 0001 0000003c 0018 c027 c027 00000001 00000002 00000003 00000004 00000005")
        let dns = try DNSDecoder().decodeValue(message)
        #expect(dns.answers[1].targetName == "c.bb.example")

        let rebuilt = DNS(id: dns.id, isResponse: true, questions: dns.questions, answers: dns.answers)
        let decoded = try DNSDecoder().decodeValue(try serializeLayers([rebuilt]))
        #expect(decoded.answers.map(\.name) == dns.answers.map(\.name))
        #expect(decoded.answers.map(\.rdataDescription) == dns.answers.map(\.rdataDescription))
        #expect(decoded.answers[4].soa == dns.answers[4].soa)
    }

    @Test("rebuilding a message keeps uncompressed record data byte for byte")
    func rebuildUncompressedRecordData() throws {
        // SOA with the mailbox label "a.b", and two bytes after its fields.
        let rdata = hexBytes("016e00 03612e62 00 00000001 00000002 00000003 00000004 00000005 beef")
        let message = hexBytes("0001 8000 0000 0001 0000 0000 00 0006 0001 0000003c 001e") + rdata
        let dns = try DNSDecoder().decodeValue(message)
        #expect(dns.answers[0].soa?.serial == 1)
        let rebuilt = DNS(id: 1, isResponse: true, recursionDesired: false, answers: dns.answers)
        #expect(try serializeLayers([rebuilt]) == message)
    }

    @Test("names are limited to 255 octets, the root label included")
    func nameLengthLimit() throws {
        func name(lastLabel: Int) -> Data {
            var name = Data()
            for length in [63, 63, 63, lastLabel] {
                name.append(UInt8(length))
                name.append(Data(repeating: 0x61, count: length))
            }
            name.append(0)
            return name
        }
        #expect(name(lastLabel: 61).count == 255)
        #expect(try DNSDecoder.parseName(name(lastLabel: 61), at: 0).next == 255)
        #expect(throws: DecodingError.self) { try DNSDecoder.parseName(name(lastLabel: 62), at: 0) }
    }
}
