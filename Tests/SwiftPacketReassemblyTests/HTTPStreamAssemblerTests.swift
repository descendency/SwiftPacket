import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

@Suite("HTTPStreamAssembler")
struct HTTPStreamAssemblerTests {
    @Test("HTTPStreamAssembler decodes chunked and Content-Length keep-alive messages across segments")
    func httpStreamAssembler() async {
        let raw =
            "POST /a HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 5\r\n\r\nhello"
            + "GET /b HTTP/1.1\r\nHost: ex.com\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        let packets = TCPFixtures.segments(Array(raw.utf8), chunk: 11, start: 100)
        let assembler = HTTPStreamAssembler()
        var events: [HTTPStreamEvent] = []
        for pkt in packets { events += await assembler.process(pkt) }
        events += await assembler.close()

        #expect(events.count == 2)
        #expect(String(decoding: events[0].body, as: UTF8.self) == "hello")
        #expect(events[0].message.host == "ex.com")
        #expect(String(decoding: events[1].body, as: UTF8.self) == "Wikipedia")
        #expect(events[1].message.bodyFraming == .chunked)
    }
}
