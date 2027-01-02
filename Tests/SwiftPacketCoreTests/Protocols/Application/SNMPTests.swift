import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("SNMP")
struct SNMPTests {
    /// An element whose content is built from others.
    private func tlv(_ tag: UInt8, _ parts: Data...) -> Data {
        let body = parts.reduce(Data(), +)
        return Data(body.count < 128 ? [tag, UInt8(body.count)] : [tag, 0x82, UInt8(body.count >> 8), UInt8(body.count & 255)]) + body
    }
    private let sysDescr = hexBytes("06 08 2b06010201010100")
    private let upTime = hexBytes("06 08 2b06010201010300")

    private func community(_ version: UInt8, _ pdu: Data) -> Data {
        tlv(0x30, hexBytes("0201") + Data([version]), tlv(4, Data("public".utf8)), pdu)
    }

    @Test("A request of version 1 and its answer")
    func versionOne() throws {
        let request = community(0, tlv(0xA0, hexBytes("02022710 020100 020100"), tlv(0x30, tlv(0x30, sysDescr, hexBytes("0500")))))
        let asked = try #require(SNMPMessage.parse(request))
        #expect(asked.version == .v1 && asked.version.name == "1" && asked.community == Data("public".utf8))
        #expect(asked.pdu?.kind == .get && asked.pdu?.requestID == 10_000 && asked.security == nil)
        #expect(asked.pdu?.bindings == [.init(name: "1.3.6.1.2.1.1.1.0", value: .null)])

        // Some agents write every length in two bytes.
        let long = hexBytes("30 820034 020100 0406 7075626c6963 a2 820025 02022710 020102 020101 30 820017 30 820013 06 08 2b06010201010100 04 820005 526f757465")
        let answer = try #require(SNMPMessage.parse(long)?.pdu)
        #expect(answer.kind == .response && answer.errorName == "noSuchName" && answer.errorIndex == 1)
        #expect(answer.bindings.first?.value == .octets(Data("Route".utf8)))
    }

    @Test("Every kind of value")
    func values() throws {
        let values = [
            "0201ff", "0500", "40040a000001", "410500ffffffff", "420107", "430203e8", "440101", "4604ffffffff", "8000", "8100", "8200",
            "06032b0601", "4701aa",
        ]
        let list = values.map { tlv(0x30, upTime, hexBytes($0)) }.reduce(Data(), +)
        let message = community(1, tlv(0xA2, hexBytes("020101 020100 020100"), tlv(0x30, list)))
        let pdu = try #require(SNMPMessage.parse(message)?.pdu)
        #expect(pdu.bindings.map(\.value) == [
            .integer(-1), .null, .address(IPv4Address(10, 0, 0, 1)), .counter(0xFFFF_FFFF), .gauge(7), .ticks(1000),
            .opaque(Data([1])), .counter64(0xFFFF_FFFF), .noSuchObject, .noSuchInstance, .endOfView, .object("1.3.6.1"),
            .other(tag: 0x47, Data([0xAA])),
        ])
    }

    @Test("Bulk requests and both kinds of traps")
    func others() throws {
        let bulk = community(1, tlv(0xA5, hexBytes("020101 020102 02010a"), tlv(0x30, tlv(0x30, sysDescr, hexBytes("0500")))))
        let asked = try #require(SNMPMessage.parse(bulk)?.pdu)
        #expect(asked.nonRepeaters == 2 && asked.maxRepetitions == 10 && asked.errorStatus == 0)

        let old = tlv(0xA4, hexBytes("06042b060104 40040a000001 020103 020100 430164"), tlv(0x30))
        let trap = try #require(SNMPMessage.parse(community(0, old))?.pdu?.trap)
        #expect(trap.enterprise == "1.3.6.1.4" && trap.agent == IPv4Address(10, 0, 0, 1))
        #expect(trap.name == "linkUp" && trap.uptime == 100)
        // Version 2c has another message for traps, and version 1 no bulk requests.
        #expect(SNMPMessage.parse(community(1, old)) == nil)
        #expect(SNMPMessage.parse(bulk.replacing(at: 4, with: 0)) == nil)
    }

    private func versionThree(flags: UInt8, _ data: Data) -> Data {
        let user = tlv(0x30, hexBytes("0403800001 020107 02020100"), tlv(4, Data("alice".utf8)), hexBytes("0400 0400"))
        return tlv(
            0x30, hexBytes("020103"), tlv(0x30, hexBytes("020105 020205dc 0401") + Data([flags]), hexBytes("020103")),
            tlv(4, user), data)
    }

    @Test("Version 3, readable and encrypted")
    func versionThree() throws {
        let pdu = tlv(0xA0, hexBytes("020101 020100 020100"), tlv(0x30))
        let message = versionThree(flags: 5, tlv(0x30, hexBytes("0403800001 0403637478"), pdu))
        let open = try #require(SNMPMessage.parse(message))
        let security = try #require(open.security)
        #expect(open.version == .v3 && open.community == nil && open.contextName == "ctx" && open.pdu?.kind == .get)
        #expect(security.messageID == 5 && security.maximumSize == 1500 && security.userName == "alice")
        #expect(security.isAuthenticated && !security.isEncrypted && security.isReportable)
        #expect(security.engineID == hexBytes("800001") && security.engineBoots == 7 && security.engineTime == 256)

        let sealed = try #require(SNMPMessage.parse(versionThree(flags: 7, hexBytes("0403aabbcc"))))
        #expect(sealed.pdu == nil && sealed.body == .encrypted(hexBytes("aabbcc")) && sealed.security?.userName == "alice")
    }

    @Test("Cut off and changed messages are refused or read, and never stop the process")
    func hostile() throws {
        let pdu = tlv(0xA0, hexBytes("020101 020100 020100"), tlv(0x30, tlv(0x30, sysDescr, hexBytes("0500"))))
        let messages = [community(0, pdu), versionThree(flags: 4, tlv(0x30, hexBytes("0400 0400"), pdu))]
        for message in messages {
            for count in 0..<message.count { #expect(SNMPMessage.parse(message.prefix(count)) == nil) }
            for place in message.indices {
                for value in [0, 1, 0x30, 0x7F, 0x80, 0x84, 0x88, 0xFF] as [UInt8] {
                    _ = SNMPMessage.parse(message.replacing(at: place, with: value))
                }
            }
            // A slice has other indices.
            #expect(SNMPMessage.parse((Data([1, 2, 3]) + message).dropFirst(3)) != nil)
        }
        // A number beyond 64 bits, and other protocols in ASN.1.
        #expect(SNMPMessage.parse(community(0, tlv(0xA0, hexBytes("0209 010203040506070809 020100 020100"), tlv(0x30)))) == nil)
        #expect(!SNMPMessage.looksLikeSNMP(hexBytes("300c 020101 6007 020103 0400 8000")))
        #expect(!SNMPMessage.looksLikeSNMP(hexBytes("30ff 020101 0400 0000 0000")))
    }
}

extension Data {
    fileprivate func replacing(at place: Int, with value: UInt8) -> Data {
        var copy = Data(self)
        copy[place] = value
        return copy
    }
}
