import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("BGP message contents")
struct BGPContentsTests {
    private func message(_ type: UInt8, _ body: String) throws -> BGPMessage {
        let body = hexBytes(body)
        let length = 19 + body.count
        let bytes = Data(repeating: 0xff, count: 16) + Data([UInt8(length >> 8), UInt8(length & 255), type]) + body
        return try #require(BGPMessage.parse(bytes))
    }

    @Test("OPEN with multiprotocol, four-octet AS and add-path")
    func open() throws {
        // AS_TRANS, 180 seconds, 192.0.2.1, one parameter with three capabilities.
        let open = try #require(try message(1, "04 5ba0 00b4 c0000201 14 02 12 0104 0002 0001 4104 0001 1170 4504 0001 01 03").open)
        #expect(open.version == 4)
        #expect(open.shortAS == 23456)
        #expect(open.autonomousSystem == 70000)
        #expect(open.holdTime == 180)
        #expect(open.identifier == IPv4Address(192, 0, 2, 1))
        #expect(open.capabilities.map(\.code) == [1, 65, 69])
        #expect(open.capabilities[0].value == .multiprotocol(.ipv6Unicast))
        let options = BGPSessionOptions(sender: open, receiver: open)
        #expect(options.fourOctetAS)
        #expect(options.addPathFamilies == [.ipv4Unicast])
    }

    @Test("UPDATE with a withdrawn prefix, attributes and announced prefixes")
    func update() throws {
        let update = try #require(
            try message(
                2,
                """
                0002 080b 001f
                40 01 01 00
                40 02 0a 02 02 0001 1170 0000 fde8
                40 03 04 c0000201
                c0 08 04 ffff ff01
                18 c63364 19 cb007180
                """).update(options: BGPSessionOptions(fourOctetAS: true)))
        #expect(update.withdrawn.map(\.description) == ["11.0.0.0/8"])
        #expect(update.announced.map(\.description) == ["198.51.100.0/24", "203.0.113.128/25"])
        #expect(update.attribute(1)?.value == .origin(.igp))
        guard case .asPath(let path)? = update.attribute(2)?.value else { throw DecodingError.malformed("path") }
        #expect(path.map(\.numbers) == [[70000, 65000]])
        guard case .communities(let list)? = update.attribute(8)?.value else { throw DecodingError.malformed("communities") }
        #expect(list.map(\.rawValue) == [0xffff_ff01])
        #expect(list[0].name != nil)
        #expect(update.endOfRIB == nil)
    }

    @Test("An empty UPDATE ends the initial routes")
    func endOfRIB() throws {
        #expect(try message(2, "0000 0000").update()?.endOfRIB == .ipv4Unicast)
        #expect(try message(2, "0000 0006 800f 03 0002 01").update()?.endOfRIB == .ipv6Unicast)
    }

    @Test("NOTIFICATION with a reason for the shutdown")
    func notification() throws {
        let notice = try #require(try message(3, "06 02 05 6c61746572").notification)
        #expect(notice.code == 6)
        #expect(notice.shutdownReason == "later")
        #expect(try message(3, "0605").notification?.shutdownReason == nil)
    }

    @Test("ROUTE-REFRESH and its markers")
    func refresh() throws {
        let begin = try #require(try message(5, "0002 01 01").routeRefresh)
        #expect(begin.family == .ipv6Unicast)
        #expect(begin.kind == .begin)
    }

    @Test("A prefix longer than its family allows makes the message unreadable")
    func badPrefix() throws {
        #expect(try message(2, "0000 0000 21 0a000001").update() == nil)
        #expect(try message(2, "0000 0000 18 0a").update() == nil)
    }
}
