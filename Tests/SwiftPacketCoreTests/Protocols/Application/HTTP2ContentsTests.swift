import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("HTTP/2 connections, gRPC and WebSocket")
struct HTTP2ContentsTests {
    private func frame(_ type: UInt8, _ flags: UInt8, _ stream: UInt8, _ body: Data) -> Data {
        Data([0, UInt8(body.count >> 8), UInt8(body.count & 0xFF), type, flags, 0, 0, 0, stream]) + body
    }

    @Test("A connection of another implementation, in pieces of seven bytes")
    func connection() throws {
        var connection = HTTP2Connection()
        var events = [HTTP2Connection.Event]()
        for (fromServer, text) in HTTP2Fixture.parts {
            var bytes = Data(base64Encoded: text, options: .ignoreUnknownCharacters)!
            while !bytes.isEmpty {
                events += try connection.receive(Data(bytes.prefix(7)), fromServer: fromServer)
                bytes = bytes.dropFirst(7)
            }
        }
        let first = try #require(events.first { $0.block != nil })
        #expect(first.contents == .headers(fragment: first.frame.headerBlockFragment!, priority: .init(dependency: 0, isExclusive: true, weight: 200)))
        #expect(first.block?[":path"] == "/one" && first.endsStream)
        #expect(first.block?.fields.last?.coding == .neverIndexed && first.block?["authorization"] == "secret")

        let pushed = try #require(events.first { $0.promisedStreamID != nil })
        #expect(pushed.promisedStreamID == 2 && pushed.block?[":path"] == "/pushed")
        let body = try #require(events.first { $0.contents == .data(Data("body".utf8)) })
        #expect(body.frame.paddingLength == 6 && body.endsStream)
        #expect(events.contains { $0.streamID == 2 && $0.contents == .resetStream(HTTP2ErrorCode(rawValue: 8)) })
        #expect(events.contains { $0.contents == .alternativeService(origin: "https://example.test", value: "h3=\":443\"; ma=60") })
        #expect(events.contains { $0.contents == .ping(Data("12345678".utf8), isAcknowledgment: true) })
        #expect(events.contains { event in
            guard case .settings(let list) = event.contents else { return false }
            return list.map(\.name) == ["HEADER_TABLE_SIZE", "MAX_FRAME_SIZE"] && list.map(\.value) == [128, 20000]
        })
        #expect(events.contains { $0.block?.sizeUpdates == [128] && $0.fromServer })

        let calls = try events.compactMap { event -> GRPCMessage? in
            guard case .data(let bytes) = event.contents, event.streamID == 3 else { return nil }
            return try GRPCMessage.parse(bytes)
        }
        #expect(calls.map(\.body) == [Data("abc".utf8), Data("zz".utf8)] && calls.map(\.isCompressed) == [false, true])
        let status = events.last { $0.block != nil }?.block?["grpc-status"].flatMap(Int.init)
        #expect(status.flatMap(GRPCMessage.statusName) == "NOT_FOUND")
        guard case .goAway(3, let error, let text) = events.last?.contents else { throw DecodingError.malformed("no GOAWAY") }
        #expect(error.description == "ENHANCE_YOUR_CALM" && text == Data("calm".utf8))
        #expect(connection.connectionWindow(fromServer: false) == 65535 - 8)
        #expect(connection.connectionWindow(fromServer: true) == 65535 - 10 - 7 + 1000)
    }

    @Test("A header block over several frames, and frames that have no place in it")
    func continuation() throws {
        var connection = HTTP2Connection()
        let start = HTTP2.connectionPreface + frame(1, 1, 1, Data([0x82, 0x84]))
        let first = try connection.receive(start, fromServer: false)
        #expect(first.map(\.block) == [nil])
        var broken = connection
        let event = try connection.receive(frame(9, 4, 1, Data([0x86])), fromServer: false).first
        #expect(event?.block?.headers.map(\.name) == [":method", ":path", ":scheme"] && event?.endsStream == true)
        #expect(throws: DecodingError.self) { try broken.receive(frame(0, 0, 1, Data()), fromServer: false) }
        let later = try broken.receive(frame(6, 0, 0, Data(count: 8)), fromServer: false)
        #expect(later.isEmpty)
    }

    @Test("Bodies of rare frames, and bodies of a wrong size")
    func bodies() throws {
        func contents(_ type: UInt8, _ hex: String) throws -> HTTP2FrameContents {
            guard case .frame(let frame, _) = HTTP2Framer.parseFrame(frame(type, 0, 0, hexBytes(hex))) else {
                throw DecodingError.malformed("no frame")
            }
            return try frame.contents()
        }
        #expect(try contents(12, "0004 68747470 0001 61") == .origins(["http", "a"]))
        #expect(try contents(16, "00000005 753d31") == .priorityUpdate(streamID: 5, value: "u=1"))
        #expect(try contents(2, "80000003 0f") == .priority(.init(dependency: 3, isExclusive: true, weight: 16)))
        #expect(try contents(11, "01") == .other(type: 11, Data([1])))
        #expect(HTTP2ErrorCode(rawValue: 99).description == "0x00000063")
        for (type, hex) in [(2, "00"), (3, "0000"), (4, "000100"), (6, "00"), (7, "00"), (8, "000000"), (12, "0009 61")] {
            #expect(throws: DecodingError.self) { try contents(UInt8(type), hex) }
        }
    }

    @Test("The WebSocket examples of RFC 6455")
    func webSocket() throws {
        let hello = try #require(try WebSocketFrame.parse(hexBytes("8185 37fa213d 7f9f4d5158 ff")))
        #expect(hello.text == "Hello" && hello.isMasked && hello.isFinal && hello.wireLength == 11)
        let part = try #require(try WebSocketFrame.parse(hexBytes("0103 48656c")))
        #expect(part.text == "Hel" && !part.isFinal && !part.isMasked)
        let long = try #require(try WebSocketFrame.parse(hexBytes("827e0100") + Data(count: 256)))
        #expect(long.opcode == .binary && long.payload.count == 256)
        let huge = try #require(try WebSocketFrame.parse(hexBytes("827f0000000000010000") + Data(count: 65536)))
        #expect(huge.payload.count == 65536)
        let end = try #require(try WebSocketFrame.parse(hexBytes("8805 03e9 627965")))
        #expect(end.closeCode == 1001 && end.closeReason == "bye" && WebSocketFrame.closeCodeName(1001) == "going away")
        #expect(try WebSocketFrame.parse(hexBytes("8185 37fa21")) == nil)
        #expect(throws: DecodingError.self) { try WebSocketFrame.parse(hexBytes("0900")) }
        #expect(WebSocketFrame.acceptValue(forKey: "dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    }
}
