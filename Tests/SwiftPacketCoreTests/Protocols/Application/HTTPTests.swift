import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("HTTP/1.x framing")
struct HTTPTests {
    @Test("the HTTP/2 preface never emits an HTTP/1 request")
    func connectionPreface() {
        for length in [18, 24] {
            guard case .notHTTP = HTTPFramer.parse(Data(HTTP2.connectionPreface.prefix(length))) else {
                Issue.record("HTTP/2 mistaken for HTTP/1")
                return
            }
        }
    }

    @Test("an HTTP request frames its method, target, and Content-Length body")
    func httpRequest() {
        let raw = "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
        guard case let .message(message) = HTTPFramer.parse(Data(raw.utf8)) else {
            Issue.record("expected a parsed message")
            return
        }
        #expect(message.isRequest)
        if case let .request(method, target, version) = message.kind {
            #expect(method == "POST")
            #expect(target == "/submit")
            #expect(version == "HTTP/1.1")
        }
        #expect(message.host == "example.com")
        #expect(message.bodyFraming == .length(5))
        #expect(message.headerLength == raw.utf8.count - 5)  // body is the trailing "hello"
    }

    @Test("an HTTP response frames status and chunked body")
    func httpResponse() {
        let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        guard case let .message(message) = HTTPFramer.parse(Data(raw.utf8)) else {
            Issue.record("expected a parsed message")
            return
        }
        if case let .response(_, status, reason) = message.kind {
            #expect(status == 200)
            #expect(reason == "OK")
        }
        #expect(message.bodyFraming == .chunked)
    }

    @Test("incomplete and non-HTTP buffers are distinguished")
    func httpEdgeCases() {
        // No blank line yet.
        if case .incomplete = HTTPFramer.parse(Data("GET / HTTP/1.1\r\nHost: x".utf8)) {
        } else {
            Issue.record("expected incomplete")
        }
        // Not HTTP.
        if case .notHTTP = HTTPFramer.parse(Data("\u{16}\u{03}\u{01}garbage\r\n\r\n".utf8)) {
        } else {
            Issue.record("expected notHTTP")
        }
    }

    @Test("SP-09, SP-10, SP-11: HTTP chunk framer, repeated headers(named:), and framing anomalies")
    func httpChunkRepeatedHeadersAndAnomalies() throws {
        // SP-09: Chunked framer
        let chunked = Data("5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\nX-Trailer: ok\r\n\r\n".utf8)
        var offset = 0
        guard case let .chunk(d1, c1) = HTTPChunkFramer.parseChunk(chunked[offset...]) else {
            Issue.record("Expected first chunk"); return
        }
        #expect(String(decoding: d1, as: UTF8.self) == "Hello")
        offset += c1

        guard case let .chunk(d2, c2) = HTTPChunkFramer.parseChunk(chunked[offset...]) else {
            Issue.record("Expected second chunk"); return
        }
        #expect(String(decoding: d2, as: UTF8.self) == " World")
        offset += c2

        guard case let .finalChunk(trailers, c3) = HTTPChunkFramer.parseChunk(chunked[offset...]) else {
            Issue.record("Expected final chunk"); return
        }
        #expect(trailers == [HTTPHeader(name: "X-Trailer", value: "ok")])
        #expect(offset + c3 == chunked.count)
        #expect(HTTPChunkFramer.parseChunk(Data("ZZZ\r\n".utf8)) == .malformed)
        #expect(HTTPChunkFramer.parseChunk(Data("5\r\nHel".utf8)) == .incomplete)

        // SP-10 & SP-11: Repeated headers + anomalies (CL+TE conflict, multiple differing CL, bare LF)
        let smuggling = Data(
            "POST /admin HTTP/1.1\nHost: victim\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nContent-Length: 12\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
                .utf8)
        guard case let .message(msg) = HTTPFramer.parse(smuggling) else {
            Issue.record("Expected HTTPMessage"); return
        }
        #expect(msg.headers(named: "set-cookie") == ["a=1", "b=2"])
        #expect(msg.anomalies.contains(.bareLineFeed))
        #expect(msg.anomalies.contains(.conflictingContentLengthAndTransferEncoding))
        #expect(msg.anomalies.contains(.duplicateContentLength))
        #expect(msg.anomalies.contains(.multipleDifferentContentLengths))
    }
}
