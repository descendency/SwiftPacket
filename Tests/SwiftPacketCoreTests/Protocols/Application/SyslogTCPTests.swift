import Foundation
import Testing
@testable import SwiftPacketCore

@Suite("Syslog over TCP")
struct SyslogTCPTests {
    private static func parse(_ text: String) -> (text: String, priority: UInt8?, SyslogTCPFramer.Framing, Int)? {
        guard case let .message(layer, framing, consumed) = SyslogTCPFramer.parse(Data(text.utf8)) else { return nil }
        return (layer.message, layer.priority, framing, consumed)
    }

    @Test("messages with a length may hold line breaks")
    func octetCounting() throws {
        let first = try #require(Self.parse("9 <34>a\nbcd5 <1>e"))
        #expect(first == ("a\nbcd", 34, .octetCounting, 11))
        #expect(try #require(Self.parse("5 <1>ef")) == ("ef", 1, .octetCounting, 7))
    }

    @Test("messages that end with a line feed or zero", arguments: ["\n", "\0"])
    func nonTransparent(end: String) throws {
        #expect(try #require(Self.parse("<34>one\(end)<35>two\(end)")) == ("one", 34, .nonTransparent, 8))
    }

    @Test("a number that is not a length is text")
    func numberInText() throws {
        #expect(try #require(Self.parse("12 monkeys\n")) == ("12 monkeys", nil, .nonTransparent, 11))
        #expect(try #require(Self.parse("20231114T221320 up\n")).text == "20231114T221320 up")
        #expect(try #require(Self.parse("\n")) == ("", nil, .nonTransparent, 1))
    }

    @Test("a message that is not complete", arguments: ["", "1", "12", "12 ", "12 <34>a", "<34>text"])
    func incomplete(text: String) {
        guard case .incomplete = SyslogTCPFramer.parse(Data(text.utf8)) else { Issue.record("not incomplete"); return }
    }

    @Test("messages above the limit", arguments: ["99 <34>", "<34>0123456789"])
    func limit(text: String) {
        guard case .malformed = SyslogTCPFramer.parse(Data(text.utf8), maxLength: 10) else { Issue.record("no limit"); return }
    }
}
