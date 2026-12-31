import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("NTP contents")
struct NTPContentsTests {
    private func decode(_ bytes: Data) throws -> NTP { try #require(try NTPDecoder().decode(bytes).layer as? NTP) }
    private func header(stratum: UInt8, source: String) -> Data {
        Data([0x24, stratum, 6, 0xe9]) + Data(count: 8) + hexBytes(source) + Data(count: 32)
    }

    @Test("The reference identifier depends on the stratum")
    func reference() throws {
        #expect(try decode(header(stratum: 0, source: "52415445")).kissCode == "RATE")
        #expect(try decode(header(stratum: 1, source: "47505300")).referenceClock == "GPS")
        let server = try decode(header(stratum: 2, source: "c0000201"))
        #expect(server.referenceAddress == IPv4Address(192, 0, 2, 1))
        #expect(server.kissCode == nil && server.referenceClock == nil)
        #expect(try decode(header(stratum: 16, source: "00000000")).referenceAddress == nil)
        #expect(try decode(header(stratum: 0, source: "00000000")).kissCode == nil)
    }

    @Test("Extension fields and codes")
    func trailer() throws {
        let start = header(stratum: 2, source: "c0000201")
        #expect(try decode(start).authenticator == nil)
        #expect(try decode(start + Data(count: 4)).authenticator == .cryptoNAK)
        let field = hexBytes("0104 0010") + Data(repeating: 7, count: 12)
        let padded = hexBytes("2005 001c") + Data(count: 24)
        let digest = Data(repeating: 9, count: 16)
        let message = try decode(start + field + padded + hexBytes("00000005") + digest)
        #expect(message.extensions.map(\.type) == [0x0104, 0x2005])
        #expect(message.extensions[0].name == "Unique Identifier")
        #expect(message.authenticator == .code(keyID: 5, digest: digest))
        #expect(message.authenticatedBytes.count == 48 + 16 + 28)
        // The digest comes from the hashlib of Python over "key" and 48 zero bytes with 0x23 first.
        let signed = try decode(Data([0x23]) + Data(count: 47) + hexBytes("00000001 466354ed30e5c87e7e69c1a118057856"))
        #expect(signed.isAuthentic(key: Data("key".utf8), algorithm: .md5))
        #expect(!signed.isAuthentic(key: Data("kez".utf8), algorithm: .md5))
        #expect(!signed.isAuthentic(key: Data("key".utf8), algorithm: .sha1))
    }

    @Test("Control variables, associations and failures")
    func control() throws {
        let text = Data("version=\"ntpd 4, x\", leap=0,tai\r\n".utf8)
        let answer = try decode(hexBytes("16 82 0001 0615 0000 0000") + Data([0, UInt8(text.count)]) + text)
        let variables = try #require(answer.control?.variables)
        #expect(variables.map(\.name) == ["version", "leap", "tai"])
        #expect(variables.map(\.value) == ["ntpd 4, x", "0", nil])
        #expect(answer.control?.operationName == "READVAR")
        let list = try decode(hexBytes("16 81 0001 0615 0000 0000 0008 0005 961a 0006 9014"))
        #expect(list.control?.associations.map(\.id) == [5, 6])
        #expect(try decode(hexBytes("16 c2 0001 0500 0000 0000 0000")).control?.failure == .variable)
    }
}

@Suite("DHCPv4 options")
struct DHCPv4OptionTests {
    @Test("Values by type", arguments: [
        (3, "0a000001 0a000002", DHCPOptionValue.addresses([IPv4Address(10, 0, 0, 1), IPv4Address(10, 0, 0, 2)])),
        (1, "ffffff00", .address(IPv4Address(255, 255, 255, 0))),
        (2, "fffff1f0", .seconds(-3600)), (51, "00015180", .seconds(86400)), (26, "05dc", .number(1500)),
        (19, "01", .flag(true)), (80, "", .present), (80, "01", .other(Data([1]))), (3, "0a0000", .other(hexBytes("0a0000"))),
        (252, "687474703a2f2f782f0a", .text("http://x/")),
        (61, "01 020000000001", .identifier(type: 1, hexBytes("020000000001"))),
        (77, "6c6162", .userClasses(["lab"])), (77, "03 6c6162 01 78", .userClasses(["lab", "x"])),
        (119, "03656e67 076578616d706c65 00 05 73616c6573 c004", .domains(["eng.example", "sales.example"])),
        (119, "c000", .other(hexBytes("c000"))),
        (81, "04 0000 0161 0162 00", .clientFQDN(flags: 4, name: "a.b")),
        (125, "00007ed9 05 01 03 763230", .vendorData([32473: [.init(code: 1, value: Data("v20".utf8))]])),
        (43, "0104 00000002", .vendorOptions([.init(code: 1, value: hexBytes("00000002"))])),
    ])
    func values(code: Int, hex: String, expected: DHCPOptionValue) {
        #expect(DHCPOptionValue(code: UInt8(code), bytes: hexBytes(hex)) == expected)
    }

    /// The example of RFC 3442 for 10.17.0.0/16 and the default route.
    @Test("Classless routes and relay agent facts")
    func lists() {
        #expect(
            DHCPOptionValue(code: 121, bytes: hexBytes("10 0a11 0a000001 00 0a000002"))
                == .routes([
                    .init(destination: IPv4Address(10, 17, 0, 0), prefixLength: 16, router: IPv4Address(10, 0, 0, 1)),
                    .init(destination: .any, prefixLength: 0, router: IPv4Address(10, 0, 0, 2)),
                ]))
        guard case .relayAgent(let facts) = DHCPOptionValue(
            code: 82, bytes: hexBytes("0102 0007 0504 0a280000 0705 0105 616263 0a01 80"))
        else {
            Issue.record("Expected relay agent facts")
            return
        }
        #expect(facts.map(\.name) == ["circuit", "link-selection", "radius", "flags"])
        #expect(facts[1].value == .address(IPv4Address(10, 40, 0, 0)))
        #expect(facts[2].value == .radiusAttributes([RADIUSAttribute(type: 1, value: Data("abc".utf8))]))
        #expect(facts[3].value == .flags(isUnicast: true))
    }

    @Test("Boot server and file come from the header or from options")
    func boot() throws {
        var bytes = Data([2, 1, 6, 0]) + Data(count: 232)
        bytes.replaceSubrange(44..<48, with: Data("tftp".utf8))
        bytes.replaceSubrange(108..<112, with: Data("file".utf8))
        let layer = try #require(try DHCPv4Decoder().decode(bytes).layer as? DHCPv4)
        #expect(layer.bootServerName == "tftp" && layer.bootFile == "file")
        let options = hexBytes("63825363 43 03 616263 ff")
        let other = try #require(try DHCPv4Decoder().decode(bytes + options).layer as? DHCPv4)
        #expect(other.bootServerName == "tftp" && other.bootFile == "abc")
    }
}

@Suite("Syslog contents")
struct SyslogContentsTests {
    private func contents(_ text: String) throws -> SyslogContents {
        try #require(try SyslogDecoder().decode(Data(text.utf8)).layer as? Syslog).contents
    }

    /// The examples of RFC 5424 section 6.5.
    @Test("RFC 5424 messages")
    func ietf() throws {
        let first = try contents(
            "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \u{feff}'su root' failed for lonvick on /dev/pts/8")
        #expect(first.format == .ietf)
        #expect(
            first.time
                == .init(year: 2003, month: 10, day: 11, hour: 22, minute: 14, second: 15, fraction: "003", offset: 0))
        #expect(first.hostName == "mymachine.example.com" && first.appName == "su" && first.processID == nil)
        #expect(first.messageID == "ID47" && first.isMarkedUTF8)
        #expect(first.text == "'su root' failed for lonvick on /dev/pts/8")
        let last = try contents(
            "<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 evntslog 8710 ID47 "
                + "[exampleSDID@32473 iut=\"3\" eventSource=\"App\\\"lication\"][examplePriority@32473 class=\"high\"]")
        #expect(last.time?.offset == -420)
        #expect(last.structuredData.map(\.id) == ["exampleSDID@32473", "examplePriority@32473"])
        #expect(last.structuredData[0].values("eventSource") == ["App\"lication"])
        #expect(last.text == nil)
    }

    /// The first example of RFC 3164 section 5.4, and forms in common use.
    @Test("Older messages")
    func bsd() throws {
        let first = try contents("<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8")
        #expect(first.format == .bsd && first.hostName == "mymachine" && first.appName == "su")
        #expect(first.time?.month == 10 && first.time?.year == nil)
        #expect(first.text == "'su root' failed for lonvick on /dev/pts/8")
        let second = try contents("<38>Nov  4 2023 22:14:15 web1 sshd[812]: Accepted")
        #expect(second.time?.year == 2023 && second.time?.day == 4)
        #expect(second.processID == "812" && second.text == "Accepted")
        #expect(try contents("<13>Use the BFG!").format == .bare)
        #expect(try contents("<13>Oct 42 22:14:15 a b: c").format == .bare)
    }

    @Test("Formats inside the text")
    func bodies() throws {
        let head = "<134>Nov 14 22:14:15 fw1 "
        let cef = try contents(head + "CEF:0|Ex\\|ample|Wall|1.0|100|Name|5|src=10.0.0.1 msg=two words dpt=443").body
        guard case .cef(let vendor, _, _, let id, _, _, let fields) = cef else {
            Issue.record("Expected CEF")
            return
        }
        #expect(vendor == "Ex|ample" && id == "100")
        #expect(fields == [.init(name: "src", value: "10.0.0.1"), .init(name: "msg", value: "two words"), .init(name: "dpt", value: "443")])
        guard case .leef(_, _, _, let event, let values) = try contents(head + "LEEF:2.0|V|P|1|42|^|a=1^b=2").body else {
            Issue.record("Expected LEEF")
            return
        }
        #expect(event == "42" && values.map(\.value) == ["1", "2"])
        #expect(
            try contents(head + "%ASA-6-302013: Built").body == .cisco(facility: "ASA", severity: 6, mnemonic: "302013"))
        guard case .json(let json) = try contents(head + "api: {\"ok\":true,\"n\":2}").body else {
            Issue.record("Expected JSON")
            return
        }
        #expect(json["ok"] == .bool(true) && json["n"] == .number(2))
        #expect(
            try contents(head + "fg: name=\"a b\" act=x").body
                == .keyValues([.init(name: "name", value: "a b"), .init(name: "act", value: "x")]))
        #expect(try contents(head + "slapd: conn=1 op=2 SRCH base=x").body == .text)
    }
}
