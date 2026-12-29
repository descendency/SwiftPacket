import Foundation
import SwiftPacketTestSupport
import Testing
@testable import SwiftPacketCore

@Suite("Packet parser storage and framing")
struct ParserPerformanceRegressionTests {
    @Test("ServerHello extension storage preserves order, duplicates and incomplete tails")
    func serverExtensions() throws {
        let prefix = Array(TLSFixtures.serverHelloBody().prefix(38))
        let cases: [[UInt16]] = [
            [], [0xFF01], [43], [51], [43, 51], [51, 43], [43, 51, 43],
            [0xFF01, 0xFF01], [43, 51, 16], [0xFF01, 43, 51], [43, 51],
        ]
        for types in cases {
            var block: [UInt8] = []
            for type in types {
                let content: [UInt8]
                switch type {
                case 43: content = [3, 4]
                case 51: content = [0, 29]
                case 16: content = [0, 3, 2, 104, 50]
                default: content = [0]
                }
                block += TLSFixtures.ext(type, content)
            }
            for tail in [[], [0], [0, 43], [0, 43, 0], [0, 43, 0, 2, 3]] as [[UInt8]] {
                let bytes = prefix + TLSFixtures.u16(UInt16(block.count + tail.count)) + block + tail
                let input = Data([0, 1, 2] + bytes).dropFirst(3)
                let hello = try #require(TLSServerHello.parse(input))
                #expect(hello.extensionTypes == types)
                #expect(hello.supportedVersion == (types.contains(43) ? 0x0304 : nil))
                #expect(hello.keyShareGroup == (types.contains(51) ? 29 : nil))
                #expect(hello.alpnProtocol == (types.contains(16) ? "h2" : nil))
                let ordered = types.map { String($0) }.joined(separator: "-")
                #expect(hello.ja3sString == "771,49199," + ordered)
            }
        }
    }

    @Test("First SNI survives malformed list tails, repeated extensions and subsequent ALPN")
    func firstName() throws {
        let first = [UInt8(0), 0, 3, 97, 98, 99]
        let second = [UInt8(0), 0, 1, 100]
        func sni(_ names: [UInt8]) -> [UInt8] {
            TLSFixtures.ext(0, TLSFixtures.u16(UInt16(names.count)) + names)
        }
        for cut in 0...second.count {
            let names = sni(first + second.prefix(cut)) + sni(second)
            let ext = names + TLSFixtures.ext(16, [0, 3, 2, 104, 50])
            let hello = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: ext)))
            #expect(hello.serverName == "abc")
            #expect(hello.extensionTypes == [0, 0, 16])
            #expect(hello.alpnProtocols == ["h2"])
        }
    }

    @Test("DNS name text excludes unused temporary bytes on sliced input")
    func dnsText() throws {
        for bytes in [[], [120], [195, 169], [255, 255], Array(repeating: 97, count: 63)] as [[UInt8]] {
            let name = bytes.isEmpty ? [UInt8(0)] : [UInt8(bytes.count)] + bytes + [0]
            let header: [UInt8] = [1, 2, 129, 128, 0, 1, 0, 1, 0, 0, 0, 0]
            let answer: [UInt8] = [192, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 1, 2, 3, 4]
            let input = Data([7, 8] + header + name + [0, 1, 0, 1] + answer).dropFirst(2)
            let dns = try #require(try DNSDecoder().decode(input).layer as? DNS)
            #expect(dns.questions.first?.name == String(decoding: bytes, as: UTF8.self))
            #expect(dns.answers.first?.name == dns.questions.first?.name)
            #expect(dns.answers.first?.ipv4?.description == "1.2.3.4")
        }
    }

    @Test("JA4H preserves wire order, optional sorting and excluded headers")
    func headerOrder() throws {
        func fingerprint(_ fields: [String], sorted: Bool = false) throws -> String {
            let lines = ["GET / HTTP/1.1"] + fields + ["", ""]
            let data = Data(lines.joined(separator: "\r\n").utf8)
            guard case let .message(message) = HTTPFramer.parse(data) else {
                throw SwiftPacketCore.DecodingError.malformed("test request")
            }
            return try #require(message.ja4h(sortHeaders: sorted))
        }
        let fields = ["A: 1", "B: 2", "B: 3"]
        let ordered = try fingerprint(fields)
        #expect(try fingerprint(fields.reversed(), sorted: true) == ordered)
        #expect(try fingerprint(fields.reversed()) != ordered)
        #expect(try fingerprint([]) == fingerprint([], sorted: true))
        for extra in ["cOoKiE: a=1", "REFERER: x"] {
            let variant = try fingerprint(fields + [extra])
            #expect(variant != ordered)
            #expect(variant.split(separator: "_")[1] == ordered.split(separator: "_")[1])
        }
    }
}
