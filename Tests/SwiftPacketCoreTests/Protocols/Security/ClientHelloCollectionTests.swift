import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ClientHello collection construction")
struct ClientHelloCollectionTests {
    private func alpn(_ bytes: [UInt8]) -> [UInt8] {
        TLSFixtures.ext(16, TLSFixtures.u16(UInt16(bytes.count)) + bytes)
    }

    @Test("Missing, empty and incomplete extension blocks preserve the hello", arguments: [false, true])
    func emptyBlocks(dtls: Bool) throws {
        let base = TLSFixtures.clientHello(isDTLS: dtls, extensions: [])
        let expected = try #require(TLSClientHello.parse(base, isDTLS: dtls))
        let tails: [[UInt8]] = [[], [0], [0, 0], [0, 1, 16], [0, 3, 0, 16, 0], [0, 4, 0, 16, 0, 1], [255, 255]]
        for tail in tails {
            let input = Data(base.dropLast(2)) + Data(tail)
            let parsed = try #require(TLSClientHello.parse(input, isDTLS: dtls))
            #expect(parsed.extensionTypes.isEmpty)
            #expect(parsed.alpnProtocols.isEmpty)
            #expect(parsed.firstALPNValue == nil)
            #expect(parsed.ja3 == expected.ja3)
            #expect(parsed.ja4 == expected.ja4)
        }
    }

    @Test("ALPN growth preserves order, duplicates, raw bytes and maximum length", arguments: [false, true])
    func offers(dtls: Bool) throws {
        let raw: [UInt8] = [0xFF, 0x80]
        let long = [UInt8](repeating: 97, count: 255)
        let names = [raw, Array("h2".utf8), long, Array("h2".utf8), []]
        for count in 0...names.count {
            let prefix = names.prefix(count)
            let wire = prefix.flatMap { [UInt8($0.count)] + $0 }
            let body = TLSFixtures.clientHello(isDTLS: dtls, extensions: alpn(wire))
            let slice = Data([0, 1, 2]) + body
            let hello = try #require(TLSClientHello.parse(slice.dropFirst(3), isDTLS: dtls))
            #expect(hello.alpnProtocols == prefix.map { String(decoding: $0, as: UTF8.self) })
            #expect(hello.firstALPNValue == prefix.first.map { Data($0) })
        }
    }

    @Test("A short list keeps complete names and the next extension remains independent")
    func truncatedNames() throws {
        let wire: [UInt8] = [2, 104, 50, 3, 97, 98, 99]
        for end in 0...wire.count {
            let ext = alpn(Array(wire.prefix(end))) + alpn([2, 104, 51])
            let hello = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: ext)))
            let expected = end < 3 ? ["h3"] : (end < 7 ? ["h2", "h3"] : ["h2", "abc", "h3"])
            #expect(hello.extensionTypes == [16, 16])
            #expect(hello.alpnProtocols == expected)
            #expect(hello.firstALPNValue == Data(expected[0].utf8))
        }
        let invalid = TLSFixtures.ext(16, [0xff, 0xff, 1, 65]) + alpn([1, 66])
        let hello = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: invalid)))
        #expect(hello.alpnProtocols == ["B"])
    }

    @Test("Extension order survives the initial capacity boundary")
    func extensionGrowth() throws {
        for count in [1, 23, 24, 25, 64] {
            let types = (0..<count).map { UInt16(1000 + $0) }
            let ext = types.flatMap { TLSFixtures.ext($0, []) }
            let hello = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: ext)))
            #expect(hello.extensionTypes == types)
        }
    }

    @Test("Common singleton arrays remain independent across repeated extensions and parses")
    func singletons() throws {
        let share = TLSFixtures.ext(51, [0, 5, 0, 29, 0, 1, 42])
        let common = TLSFixtures.clientHello(extensions: TLSFixtures.ext(11, [1, 0]) + share)
        let first = try #require(TLSClientHello.parse(common))
        let second = TLSFixtures.ext(51, [0, 5, 0, 23, 0, 1, 43])
        var other = TLSFixtures.clientHello(extensions: TLSFixtures.ext(11, [2, 1, 2]) + share + second)
        other.replaceSubrange(39..<41, with: [2, 0, 1])
        let next = try #require(TLSClientHello.parse(other))
        #expect(next.compressionMethods == [0, 1])
        #expect(next.ecPointFormats == [1, 2])
        #expect(next.keyShareGroups == [29, 23])
        #expect(first.compressionMethods == [0])
        #expect(first.ecPointFormats == [0])
        #expect(first.keyShareGroups == [29])
        #expect(TLSClientHello.parse(common)?.keyShareGroups == [29])
    }
}
