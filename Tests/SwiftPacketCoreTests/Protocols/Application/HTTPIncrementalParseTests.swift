import Foundation
import Testing
import SwiftPacketCore

/// A head that arrives in pieces must parse as if it had arrived at once.
@Suite("HTTP incremental parsing")
struct HTTPIncrementalParseTests {
    private static let heads = [
        "GET / HTTP/1.1\r\nHost: a\r\n\r\nbody",
        "GET / HTTP/1.1\nHost: a\n\nbody",
        "HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n folded\r\n\n",
        "HTTP/1.1 200 OK\n\r\n",
        "HTTP/1.1 200 OK\r\r\n\r\n",
        "POST /caf\u{E9} HTTP/1.1\r\nX-\u{E9}: \u{A0}v\r\nTran\u{17F}fer-Encoding: chunked\r\n\r\n",
        "nonsense\r\n\r\n",
        "GET / HTTP/1.1\r\nA: \r\r\n: b\r\nno colon\r\n\r\n",
    ]

    private static func describe(_ result: HTTPParseResult) -> String { "\(result)" }

    @Test("resuming at any split equals parsing the prefix afresh", arguments: heads)
    func everySplit(head: String) {
        let bytes = Data(head.utf8)
        for step in 1...4 {
            var progress = HTTPFramer.HeadProgress()
            for length in stride(from: step, through: bytes.count, by: step) {
                let prefix = bytes.prefix(length)
                let resumed = HTTPFramer.parse(prefix, resuming: &progress)
                #expect(Self.describe(resumed) == Self.describe(HTTPFramer.parse(prefix)))
                guard case .incomplete = resumed else { break }
            }
        }
    }

    @Test("lines that are not ASCII are kept, but never frame the message")
    func unicode() throws {
        guard case .message(let message) = HTTPFramer.parse(Data(Self.heads[5].utf8)) else {
            Issue.record("not parsed")
            return
        }
        #expect(message.headers.first == HTTPHeader(name: "X-\u{E9}", value: "v"))
        // U+017F is a lowercase S to Foundation's case-insensitive comparison,
        // but the names of fields are ASCII (RFC 9110 §5.1).
        #expect(message.header("Transfer-Encoding") == nil)
        #expect(message.bodyFraming != .chunked)
    }

    @Test("Chunk size parsing accepts slices and extensions before the body arrives")
    func sizeLine() {
        let bytes = Array("skipA ;x=1\r\n".utf8).dropFirst(4)
        #expect(HTTPChunkFramer.parseSizeLine(bytes) == .size(10, lineLength: 8))
        #expect(HTTPChunkFramer.parseSizeLine(bytes.dropLast()) == .incomplete)
        #expect(HTTPChunkFramer.parseSizeLine(bytes, maximumChunkSize: 9) == .malformed)
        for line in ["0\n", " 1\r\n", "1 x\r\n", "fffffffffffffffff\r\n", ";1\r\n"] {
            #expect(HTTPChunkFramer.parseSizeLine(Data(line.utf8)) == .malformed)
        }
    }
}
