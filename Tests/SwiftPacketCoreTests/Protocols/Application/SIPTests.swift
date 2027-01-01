import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("SIP")
struct SIPTests {
    private static func decode(_ head: String, body: Data = Data()) throws -> SIP {
        try #require(try SIPDecoder().decode(Data(head.utf8) + body).layer as? SIP)
    }

    @Test("folded header lines continue the header before them")
    func foldedHeader() throws {
        let sip = try Self.decode(
            "INVITE sip:b@x SIP/2.0\r\nSubject: I know you're there,\r\n pick up\r\n\t and say: hi\r\nCall-ID: 1\r\n\r\n")
        #expect(sip.headers.count == 2)
        #expect(sip.header("Subject") == "I know you're there, pick up and say: hi")
        #expect(sip.callID == "1")
    }

    @Test("a body that is not text is kept byte for byte")
    func binaryBody() throws {
        let body = Data([0x30, 0x82, 0xFF, 0x00, 0xC3])
        let sip = try Self.decode("MESSAGE sip:b@x SIP/2.0\r\nCall-ID: 1\r\n\r\n", body: body)
        #expect(sip.body == body)
    }

    @Test("the body ends at Content-Length", arguments: [
        ("Content-Length: 2", "hi"), ("l: 2", "hi"), ("Content-Length: 99", "hi there"), ("Content-Length: x", "hi there"),
    ])
    func contentLength(header: String, body: String) throws {
        let sip = try Self.decode("MESSAGE sip:b@x SIP/2.0\r\n\(header)\r\n\r\n", body: Data("hi there".utf8))
        #expect(sip.body == Data(body.utf8))
    }

    @Test("a keep-alive is a payload and not a broken message", arguments: ["\r\n\r\n", "\r\n"])
    func keepAlive(text: String) throws {
        let result = try SIPDecoder().decode(Data(text.utf8))
        #expect((result.layer as? Payload)?.bytes == Data(text.utf8))
        #expect(throws: DecodingError.self) { try SIPDecoder().decode(Data()) }
        #expect(throws: DecodingError.self) { try SIPDecoder().decode(Data("\r\nhello".utf8)) }
    }

    @Test("line breaks before a message are skipped and kept in its bytes")
    func leadingLineBreaks() throws {
        let text = "\r\n\r\nOPTIONS sip:b@x SIP/2.0\r\nCall-ID: 1\r\n\r\nhi"
        let sip = try Self.decode(text)
        #expect(sip.kind == .request(method: "OPTIONS", requestURI: "sip:b@x", version: "SIP/2.0"))
        #expect(sip.callID == "1")
        #expect(sip.body == Data("hi".utf8))
        #expect(sip.layerContents == Data(text.utf8))
    }

    @Test("a full name finds the one-letter form")
    func compactNames() throws {
        let sip = try Self.decode("OPTIONS sip:b@x SIP/2.0\r\nv: one\r\nVia: two\r\nX: other\r\nM: <sip:a@x>\r\n\r\n")
        #expect(sip.values(of: "via") == ["one", "two"])
        #expect(sip.header("v") == "one")
        #expect(sip.header("Contact") == "<sip:a@x>")
        #expect(sip.header("Session-Expires") == "other")
        #expect(sip.header("Subject") == nil)
    }

    @Test("messages in a stream end where Content-Length says")
    func stream() throws {
        var stream = Data("\r\n\r\nMESSAGE sip:b@x SIP/2.0\r\nl: 4\r\n\r\nhi\r\nSIP/2.0 200 OK\r\nCall-ID: 1\r\n\r\n".utf8)
        guard case .keepAlive(4) = SIPFramer.parse(stream) else { Issue.record("no keep-alive"); return }
        stream = stream.dropFirst(4)
        for count in 0..<37 {
            guard case .incomplete = SIPFramer.parse(stream.prefix(count)) else { Issue.record("\(count)"); continue }
        }
        guard case let .message(first, consumed) = SIPFramer.parse(stream) else { Issue.record("no message"); return }
        #expect(first.body == Data("hi\r\n".utf8))
        #expect(consumed == 37)
        guard case let .message(second, rest) = SIPFramer.parse(stream.dropFirst(consumed)) else {
            Issue.record("no second message")
            return
        }
        #expect(second.kind == .response(version: "SIP/2.0", statusCode: 200, reason: "OK"))
        #expect(second.body.isEmpty && rest == stream.count - consumed)
    }

    @Test("blanks, folded lines and odd bytes in headers")
    func headerText() throws {
        let text = "OPTIONS sip:b SIP/2.0\r\n  folded too early\r\nSubject \t: \u{a0}one\r\n\t two \r\n: none\r\nno colon\r\n"
            + "X-Line: a\nb\r\nX-Empty:\r\nCall-ID: a:b\r\n\r\nbody"
        var bytes = Data(text.utf8)
        bytes.replace(Data("a:b".utf8), with: Data([0x61, 0xFF, 0x62]))
        // The indexes of a slice do not start at zero.
        for data in [bytes, (Data([1, 2, 3]) + bytes).dropFirst(3)] {
            let message = try #require(SIPDecoder().decode(data).layer as? SIP)
            #expect(message.headers == [
                HTTPHeader(name: "Subject", value: "one two"), HTTPHeader(name: "X-Line", value: "a\nb"),
                HTTPHeader(name: "X-Empty", value: ""), HTTPHeader(name: "Call-ID", value: "a\u{FFFD}b"),
            ])
            #expect(message.body == Data("body".utf8))
        }
    }

    @Test("a stream that is not SIP", arguments: [
        "GET / HTTP/1.1\r\n\r\n", "OPTIONS sip:b SIP/2.0\r\nl: -1\r\n\r\n", "OPTIONS sip:b SIP/2.0\r\nl: 99999999999999999999\r\n\r\n",
    ])
    func brokenStream(text: String) {
        guard case .malformed = SIPFramer.parse(Data(text.utf8)) else { Issue.record("accepted"); return }
        guard case .malformed = SIPFramer.parse(Data(repeating: 0x41, count: 50), maxHeadLength: 50) else {
            Issue.record("no limit")
            return
        }
    }
}
