import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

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

    @Test("HPACK table sizes count wire bytes when a string is not UTF-8")
    func tableSizeOfInvalidUTF8() throws {
        var table = HPACKDynamicTable()
        // Limit the table to 80, then add two literals: "a" with ten 0xE9 bytes, and "b": "x".
        let block = hexBytes("3f31 4001610a e9e9e9e9e9e9e9e9e9e9 4001620178")
        _ = try HPACKDecoder.decode(block, dynamicTable: &table)
        // (1 + 10 + 32) + (1 + 1 + 32)
        #expect(table.currentSize == 77)
        #expect(try HPACKDecoder.decode(Data([0xBF]), dynamicTable: &table).first?.name == "a")

        // A name taken from the table keeps its wire length: 0xE9 as a name, then
        // the same name by index with an empty value.
        var names = HPACKDynamicTable()
        _ = try HPACKDecoder.decode(hexBytes("4001e900 7e00"), dynamicTable: &names)
        #expect(names.currentSize == 66)
        names.setMaxSize(33)
        #expect(names.currentSize == 33)
        #expect(names.entries.count == 1)
    }

    /// Encodes `symbols` as HPACK does, ending with `padding` (all ones unless given).
    private func huffman(_ symbols: [Int], padding: String? = nil) -> Data {
        var bits = symbols.map { symbol in
            let (code, length) = HPACKHuffman.codes[symbol]
            let digits = String(code, radix: 2)
            return String(repeating: "0", count: length - digits.count) + digits
        }.joined()
        bits += padding ?? String(repeating: "1", count: (8 - bits.count % 8) % 8)
        return Data(stride(from: 0, to: bits.count, by: 8).map { start in
            UInt8(bits.dropFirst(start).prefix(8), radix: 2)!
        })
    }

    @Test("every Huffman code decodes, alone and among others")
    func huffmanCodes() throws {
        for symbol in 0..<256 {
            #expect(try HPACKHuffman.decode(huffman([symbol])) == [UInt8(symbol)])
        }
        let mixed = (0..<1000).map { ($0 * 167 + $0 / 7) % 256 }
        #expect(try HPACKHuffman.decode(huffman(mixed)) == mixed.map { UInt8($0) })
        #expect(try HPACKHuffman.decode(Data()) == [])
        // "www.example.com" (RFC 7541 §C.4.1).
        let example = hexBytes("f1e3 c2e5 f23a 6ba0 ab90 f4ff")
        #expect(try HPACKHuffman.decode(example) == Array("www.example.com".utf8))
    }

    @Test("Huffman padding is up to seven ones")
    func huffmanPadding() throws {
        // "0" is 00000, so three bits remain; "X" is 11111100.
        #expect(try HPACKHuffman.decode(huffman([48], padding: "111")) == [48])
        #expect(try HPACKHuffman.decode(huffman([88], padding: "")) == [88])
        let badPadding = DecodingError.malformed("HPACK invalid Huffman padding")
        #expect(throws: badPadding) { try HPACKHuffman.decode(huffman([48], padding: "110")) }
        #expect(throws: badPadding) { try HPACKHuffman.decode(huffman([48], padding: "11111111111")) }
        #expect(throws: badPadding) { try HPACKHuffman.decode(huffman([88], padding: "11111111")) }
        #expect(throws: DecodingError.malformed("HPACK unexpected EOS symbol")) {
            try HPACKHuffman.decode(huffman([48, 256], padding: "11111"))
        }
    }

    @Test("the dynamic table keeps its order while entries come and go")
    func dynamicTableOrder() {
        func header(_ number: Int) -> HTTPHeader { HTTPHeader(name: "n\(number % 10)", value: "v") }
        var table = HPACKDynamicTable(maxSize: 5 * 35)
        var fresh = table
        for number in 0..<100 { table.insert(header(number)) }
        #expect(table.entries == (95..<100).reversed().map(header))
        #expect(table.currentSize == 5 * 35)
        for number in 95..<100 { fresh.insert(header(number)) }
        #expect(table == fresh)
        fresh.insert(header(1))
        #expect(table != fresh)
        table.setMaxSize(2 * 35)
        #expect(table.entries == [header(99), header(98)])
        // An entry larger than the table empties it.
        table.insert(HTTPHeader(name: "long", value: String(repeating: "x", count: 100)))
        #expect(table.entries.isEmpty && table.currentSize == 0)
        table.insert(header(7))
        #expect(table.entries == [header(7)])
    }
}
