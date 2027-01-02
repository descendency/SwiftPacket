import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// MQTT, RFB, IRC and XMPP.
@Suite("Messaging protocols")
struct MessagingTests {
    private func text(_ value: String) -> Data { Data([0, UInt8(value.utf8.count)]) + Data(value.utf8) }
    private func packet(_ first: UInt8, _ body: Data) -> Data { Data([first, UInt8(body.count)]) + body }

    // MARK: MQTT

    @Test("MQTT CONNECT has a will, a name and a password")
    func connect() throws {
        let body =
            text("MQTT") + Data([4, 0xF6, 0, 60]) + text("me") + text("last/words") + text("gone") + text("ann")
            + text("secret")
        let bytes = packet(0x10, body)
        let message = try #require(MQTTPacket.parse(bytes + Data([0xC0, 0])))
        #expect(message.bytesConsumed == bytes.count)
        let connect = try #require(message.connect)
        #expect(connect.version == 4 && connect.startsClean && connect.keepAlive == 60 && connect.clientID == "me")
        #expect(connect.will?.topic == "last/words" && connect.will?.payload == Data("gone".utf8))
        #expect(connect.will?.qualityOfService == 2 && connect.will?.isRetained == true)
        #expect(connect.userName == "ann" && connect.password == Data("secret".utf8))
        for count in 0..<bytes.count { #expect(MQTTPacket.parse(bytes.prefix(count)) == nil) }
        // Every cut within the body, with a length that matches.
        for count in 0..<body.count { #expect(MQTTPacket.parse(packet(0x10, body.prefix(count)))?.connect == nil) }
    }

    @Test("MQTT 5 has properties, and reasons")
    func properties() throws {
        let properties = Data([0x11, 0, 0, 0, 30, 0x12]) + text("x1") + Data([0x26]) + text("a") + text("b")
        let body = Data([1, 0, UInt8(properties.count)]) + properties
        let answer = try #require(MQTTPacket.parse(packet(0x20, body))?.connectAnswer(version: 5))
        #expect(answer.hasSession && answer.code == 0)
        #expect(
            answer.properties.map(\.value) == [.number(30), .text("x1"), .pair("a", "b")])
        #expect(answer.properties.map(\.name)[0] == "Session Expiry Interval")
        // An unknown property, and a length past the end.
        #expect(MQTTPacket.parse(packet(0x20, Data([0, 0, 2, 0x7F, 0])))?.connectAnswer(version: 5) == nil)
        #expect(MQTTPacket.parse(packet(0x20, Data([0, 0, 9, 0x24, 1])))?.connectAnswer(version: 5) == nil)
        #expect(MQTTPacket.parse(packet(0x20, Data([0, 0])))?.connectAnswer(version: 4)?.properties == [])

        let bye = try #require(MQTTPacket.parse(packet(0xE0, Data([0x8B]))))
        #expect(bye.reason(version: 5)?.code == 0x8B && MQTTPacket.reasonName(0x8B) == "Server shutting down")
        #expect(MQTTPacket.parse(packet(0xE0, Data()))?.reason(version: 5)?.code == 0)
        let received = try #require(MQTTPacket.parse(packet(0x50, Data([0, 7, 0x10, 0]))))
        #expect(received.acknowledgment(version: 5)?.packetID == 7)
        #expect(received.acknowledgment(version: 5)?.code == 0x10)
        #expect(MQTTPacket.connectAnswerName(5, version: 4) == "Not authorized")
        #expect(MQTTPacket.connectAnswerName(6, version: 4) == nil)
        #expect(MQTTPacket.connectAnswerName(0x87, version: 5) == "Not authorized")
    }

    @Test("MQTT messages and topics")
    func topics() throws {
        let publish = try #require(MQTTPacket.parse(packet(0x3B, text("a/b") + Data([0, 9, 1, 2, 3]))))
        #expect(publish.header.isDuplicate && publish.header.isRetained && publish.header.qualityOfService == 1)
        let message = try #require(publish.publish(version: 4))
        #expect(message.topic == "a/b" && message.packetID == 9 && message.payload == Data([1, 2, 3]))
        #expect(message.payloadOffset == 7)
        let subscribe = try #require(
            MQTTPacket.parse(packet(0x82, Data([0, 1]) + text("a/#") + Data([1]) + text("b") + Data([0x2E]))))
        let topics = try #require(subscribe.subscribe(version: 4)).subscriptions
        #expect(topics.map(\.filter) == ["a/#", "b"] && topics.map(\.qualityOfService) == [1, 2])
        #expect(subscribe.subscribe(version: 5) == nil)
        let answer = try #require(MQTTPacket.parse(packet(0x90, Data([0, 1, 1, 0x80]))))
        #expect(answer.subscribeAnswer(version: 4)?.codes == [1, 0x80])
        let end = try #require(MQTTPacket.parse(packet(0xA2, Data([0, 2]) + text("b"))))
        #expect(end.unsubscribe(version: 3)?.filters == ["b"])
        #expect(MQTTPacket.parse(packet(0xB0, Data([0, 2])))?.subscribeAnswer(version: 4)?.codes == [])
    }

    @Test("MQTT headers that are wrong or cut")
    func header() {
        func read(_ bytes: [UInt8]) -> MQTTHeader.Reading { MQTTHeader.read(Data(bytes)) }
        #expect(read([]) == .incomplete && read([0x30]) == .incomplete && read([0x30, 0x80]) == .incomplete)
        #expect(read([0x00, 0]) == .invalid && read([0x36, 0]) == .invalid && read([0x80, 0]) == .invalid)
        #expect(read([0x30, 0xFF, 0xFF, 0xFF, 0xFF]) == .invalid)
        guard case .header(let header) = read([0x30, 0xFF, 0xFF, 0xFF, 0x7F]) else {
            Issue.record("no header")
            return
        }
        #expect(header.bodyLength == 268_435_455 && header.size == 5)
        // The same bytes in a slice that does not start at 0.
        #expect(MQTTHeader.read(Data([9, 9, 0xC0, 0]).dropFirst(2)) == read([0xC0, 0]))
    }

    // MARK: RFB

    @Test("RFB versions, security types and the desktop")
    func desktop() throws {
        #expect(RFBVersion.parse(Data("RFB 003.008\n".utf8)) == RFBVersion(major: 3, minor: 8))
        #expect(RFBVersion.parse(Data("RFB 003.889\nx".utf8))?.description == "003.889")
        for wrong in ["RFB 003.008", "RFB 003,008\n", "RFB 00x.008\n", "RFC 003.008\n"] {
            #expect(RFBVersion.parse(Data(wrong.utf8)) == nil)
        }
        #expect(!RFBVersion(major: 3, minor: 3).listsSecurityTypes && RFBVersion(major: 3, minor: 7).listsSecurityTypes)
        #expect(RFBSecurityType.vnc.description == "VNC Authentication")
        #expect(RFBSecurityType(rawValue: 99).description == "99")

        let start = Data([4, 0, 3, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 4])
        let whole = try #require(RFBServerInit.parse(start + Data("deskRest".utf8)))
        #expect(whole.width == 1024 && whole.height == 768 && whole.name == "desk" && whole.isComplete)
        #expect(whole.bytesConsumed == 28 && whole.pixelFormat.redShift == 16 && whole.pixelFormat.isTrueColor)
        #expect(RFBServerInit.parse(start + Data("de".utf8))?.isComplete == false)
        #expect(RFBServerInit.parse(start.dropLast()) == nil)
        // A name of 4 GB is only a claim.
        #expect(RFBServerInit.parse(start.prefix(20) + Data([255, 255, 255, 255, 65]))?.name == "A")

        let apple = Data([0, 2, 0, 3, 1, 2, 3, 4, 5, 6])
        #expect(RFBAppleChallenge.parse(apple)?.publicKey == Data([4, 5, 6]))
        #expect(RFBAppleChallenge.parse(apple.dropLast()) == nil)
    }

    // MARK: IRC

    @Test("IRC lines")
    func lines() throws {
        let message = try #require(IRCMessage.parse("@time=1;id=2 :ann!a@host PRIVMSG  #room :hello there: you"))
        #expect(message.tags == ["time=1", "id=2"] && message.nickname == "ann" && message.command == "PRIVMSG")
        #expect(message.parameters == ["#room", "hello there: you"])
        let answer = try #require(IRCMessage.parse(":srv 433 * ann :In use"))
        #expect(answer.number == 433 && answer.parameters.count == 3)
        #expect(IRCMessage.parse("nick ann")?.command == "NICK" && IRCMessage.parse("QUIT :")?.parameters == [""])
        for wrong in ["", " ", ":a", ":a ", "12", "1234", "A1", "@x", "{}"] { #expect(IRCMessage.parse(wrong) == nil) }
    }

    @Test("IRC offers of files")
    func offers() throws {
        let offer = try #require(
            IRCMessage.parse("PRIVMSG bob :\u{1}DCC SEND a.txt 167772161 5000 12\u{1}")?.directOffer)
        #expect(offer.kind == "SEND" && offer.name == "a.txt" && offer.address == "10.0.0.1")
        #expect(offer.port == 5000 && offer.size == 12)
        #expect(IRCDirectOffer("DCC SEND \"my file.txt\" 2001:db8::1 5000 7")?.name == "my file.txt")
        #expect(IRCDirectOffer("DCC CHAT chat 1 5000")?.address == "0.0.0.1")
        #expect(offer.token == nil && IRCDirectOffer("DCC SEND a 1 0 7 42")?.token == "42")
        #expect(IRCDirectOffer("DCC SEND a 1 80 7 T")?.token == nil)
        let resume = IRCDirectOffer("DCC RESUME a.txt 5000 99")
        #expect(resume?.address == nil && resume?.size == 99)
        for wrong in ["DCC", "DCC SEND", "DCC SEND a", "DCC SEND a 1", "DCC SEND a 1 70000", "DCC SEND a x 1", "VERSION"] {
            #expect(IRCDirectOffer(wrong) == nil)
        }
        #expect(IRCMessage.parse("PRIVMSG bob :plain")?.clientCommand == nil)
    }

    // MARK: XMPP

    private func tokens(_ text: String) -> [XMPPToken] {
        var (rest, result) = (Data(text.utf8), [XMPPToken]())
        while case .token(let token, let size) = XMPPToken.read(rest) {
            result.append(token)
            rest = rest.dropFirst(size)
        }
        return result
    }

    @Test("XMPP is read tag by tag")
    func stream() {
        #expect(
            tokens("<?xml version='1.0'?><stream:stream to=\"a>b\" id = 'x&amp;&#65;'><starttls/>hi &lt;<![CDATA[<b>]]></a >") == [
                .other, .open(name: "stream:stream", attributes: ["to": "a>b", "id": "x&A"], isClosed: false),
                .open(name: "starttls", attributes: [:], isClosed: true), .text("hi <"), .text("<b>"),
                .close(name: "a"),
            ])
    }

    @Test("XMPP that is cut waits, and other bytes do not")
    func wrongStream() {
        let tag = "<iq type='get' id='1'/>"
        for count in 1..<tag.utf8.count {
            #expect(XMPPToken.read(Data(tag.utf8.prefix(count))) == .incomplete)
        }
        for start in ["<!", "<!-", "<!-- x --", "<![CDATA[ ]]", "<?xml ?"] {
            #expect(XMPPToken.read(Data(start.utf8)) == .incomplete)
        }
        for wrong in ["<!DOCTYPE x>", "< a>", "<a b>", "<a b=c>", "<a/b>", "</a b='c'>", "<>"] {
            #expect(XMPPToken.read(Data(wrong.utf8)) == .invalid)
        }
        #expect(tokens("&bad; &#xFFFFFFFF; &") == [.text("&bad; &#xFFFFFFFF; &")])
    }
}
