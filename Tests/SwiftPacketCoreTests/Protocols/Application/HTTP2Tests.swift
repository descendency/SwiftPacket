import Foundation
import Testing
@testable import SwiftPacketCore

@Suite("HTTP/2 and HPACK")
struct HTTP2Tests {
    @Test("SP-12: HTTP/2 preface detection, frame parsing, and RFC 7541 HPACK (static, dynamic, Huffman)")
    func http2AndHPACK() throws {
        #expect(HTTP2Framer.looksLikeHTTP2Preface(HTTP2.connectionPreface))
        #expect(!HTTP2Framer.looksLikeHTTP2Preface(Data("GET / HTTP/1.1\r\n".utf8)))

        // RFC 7541 Appendix C.4.1 First Request (Huffman-encoded :authority www.example.com)
        // 82 = :method GET, 86 = :scheme http, 84 = :path /, 41 8c f1e3 c2e5 f23a 6ba0 ab90 f4ff = :authority www.example.com
        let hpackBlock1 = Data([
            0x82, 0x86, 0x84, 0x41, 0x8C,
            0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF,
        ])
        // Wrap in an HTTP/2 HEADERS frame (type=1, flags=END_HEADERS|END_STREAM=0x05, streamID=1)
        var frameBytes = Data([
            0x00, 0x00, UInt8(hpackBlock1.count), 0x01, 0x05, 0x00, 0x00, 0x00, 0x01,
        ])
        frameBytes.append(hpackBlock1)

        guard case let .frame(frame, consumed) = HTTP2Framer.parseFrame(frameBytes) else {
            Issue.record("Expected HTTP2Frame"); return
        }
        #expect(consumed == frameBytes.count)
        #expect(frame.header.type == .headers)
        #expect(frame.header.streamID == 1)
        let block = try #require(frame.headerBlockFragment)

        var table = HPACKDynamicTable()
        let headers1 = try HPACKDecoder.decode(block, dynamicTable: &table)
        #expect(headers1 == [
            HTTPHeader(name: ":method", value: "GET"),
            HTTPHeader(name: ":scheme", value: "http"),
            HTTPHeader(name: ":path", value: "/"),
            HTTPHeader(name: ":authority", value: "www.example.com"),
        ])
        #expect(table.entries == [HTTPHeader(name: ":authority", value: "www.example.com")])

        // Second request reuses dynamic table entry 62 (0xBE = 0x80 | 62)
        let headers2 = try HPACKDecoder.decode(Data([0x82, 0xBE]), dynamicTable: &table)
        #expect(headers2 == [
            HTTPHeader(name: ":method", value: "GET"),
            HTTPHeader(name: ":authority", value: "www.example.com"),
        ])
    }
}
