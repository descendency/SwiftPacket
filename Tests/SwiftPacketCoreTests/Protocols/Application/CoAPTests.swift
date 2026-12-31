import Foundation
import Testing
@testable import SwiftPacketCore

@Suite("CoAP")
struct CoAPTests {
    private static func decode(_ bytes: [UInt8]) throws -> CoAP {
        try #require(try CoAPDecoder().decode(Data(bytes)).layer as? CoAP)
    }

    @Test("RFC 7252 figure 16: a request and its answer")
    func readTemperature() throws {
        let request = try Self.decode([0x41, 0x01, 0x7D, 0x35, 0x20, 0xBB] + Array("temperature".utf8))
        #expect(request.type == .confirmable)
        #expect(request.code.method == "GET")
        #expect(request.code.isRequest)
        #expect(request.messageID == 0x7D35)
        #expect(request.token == Data([0x20]))
        #expect(request.uriPath == "/temperature")
        #expect(request.payload.isEmpty)

        let answer = try Self.decode([0x61, 0x45, 0x7D, 0x35, 0x20, 0xFF] + Array("22.3 C".utf8))
        #expect(answer.type == .acknowledgement)
        #expect(answer.code.description == "2.05")
        #expect(answer.code.name == "Content")
        #expect(answer.code.isResponse && !answer.code.isError)
        #expect(answer.payload == Data("22.3 C".utf8))
        #expect(answer.contentFormat == nil)
    }

    @Test("options with one and two extra bytes, repeated options and typed values")
    func options() throws {
        // Uri-Host, Uri-Port, Uri-Path twice, Content-Format, Max-Age, Uri-Query, Block2, Size1, No-Response
        var bytes: [UInt8] = [0x50, 0x02, 0, 1]
        bytes += [0x31, 0x68]  // 3: "h"
        bytes += [0x42, 0x16, 0x33]  // 7: 5683
        bytes += [0x41, 0x61, 0x01, 0x62]  // 11: "a", "b"
        bytes += [0x11, 60]  // 12: CBOR
        bytes += [0x20]  // 14: zero without bytes
        bytes += [0x13, 0x6E, 0x3D, 0x31]  // 15: "n=1"
        bytes += [0x81, 0x3E]  // 23: block 3, more, 1024
        bytes += [0xD2, 24, 0x01, 0x00]  // 60: 256
        bytes += [0xD1, 185, 26]  // 258
        bytes += [0xE1, 0x00, 0x00, 0xAA]  // 527: unknown
        let coap = try Self.decode(bytes)
        #expect(coap.type == .nonConfirmable)
        #expect(coap.uriHost == "h")
        #expect(coap.uriPort == 5683)
        #expect(coap.uriPath == "/a/b")
        #expect(coap.contentFormat?.description == "application/cbor")
        #expect(coap.maxAge == 0)
        #expect(coap.uriQuery == ["n=1"])
        #expect(coap.block2 == CoAPBlock(number: 3, more: true, size: 1024))
        #expect(coap.block1 == nil)
        #expect(coap.option(.size1)?.integerValue == 256)
        #expect(coap.option(.noResponse)?.integerValue == 26)
        #expect(coap.options.last?.number.description == "Option-527")
        #expect(coap.options.last?.integerValue == nil)
        #expect(CoAPOption.Number.uriPath.isCritical && CoAPOption.Number.uriPath.isUnsafeToForward)
        #expect(!CoAPOption.Number.eTag.isCritical && !CoAPOption.Number.eTag.isUnsafeToForward)
    }

    @Test("a token longer than eight bytes (RFC 8974)")
    func extendedToken() throws {
        let token = [UInt8](repeating: 7, count: 300)
        #expect(try Self.decode([0x4D, 1, 0, 1, 7] + token.prefix(20)).token == Data(token.prefix(20)))
        #expect(try Self.decode([0x4E, 1, 0, 1, 0, 31] + token).token == Data(token))
    }

    @Test("an empty message is a ping or an acknowledgement")
    func empty() throws {
        let ping = try Self.decode([0x40, 0, 0x12, 0x34])
        #expect(ping.isEmpty && ping.type == .confirmable)
    }

    @Test("messages that break the format", arguments: [
        [], [0x40], [0x40, 1, 0],
        [0x80, 1, 0, 1],  // version 2
        [0x4F, 1, 0, 1],  // reserved token length
        [0x42, 1, 0, 1, 9],  // short token
        [0x40, 1, 0, 1, 0xFF],  // marker without payload
        [0x40, 1, 0, 1, 0xF0], [0x40, 1, 0, 1, 0x0F],  // reserved difference and length
        [0x40, 1, 0, 1, 0xB5, 1],  // short option
        [0x40, 1, 0, 1, 0xE0, 0xFF, 0xFF],  // option number above 65535
        [0x40, 0, 0, 1, 0xFF, 1],  // empty message with content
    ] as [[UInt8]])
    func malformed(bytes: [UInt8]) {
        #expect(throws: DecodingError.self) { try CoAPDecoder().decode(Data(bytes)) }
    }

    @Test("a slice of a larger buffer decodes the same")
    func slice() throws {
        let bytes = Data([9, 9, 0x41, 1, 0, 1, 5, 0xB1, 0x61, 0xFF, 1])
        let coap = try #require(try CoAPDecoder().decode(bytes[2...]).layer as? CoAP)
        #expect(coap.uriPath == "/a")
        #expect(coap.payload == Data([1]))
    }
}
