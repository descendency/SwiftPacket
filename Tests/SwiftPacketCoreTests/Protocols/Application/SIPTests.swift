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
}
