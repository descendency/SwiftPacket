import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Contents of SIP, SDP, HTTP, FTP, Redis and flow records")
struct TextContentsTests {
    @Test("Digest logins of RFC 7616 §3.9.1 and RFC 2617 §3.5, and the Basic login of RFC 7617")
    func authentication() throws {
        func answer(_ algorithm: String, _ response: String) -> HTTPAuthentication? {
            HTTPAuthentication("""
                Digest username="Mufasa", realm="http-auth@example.org", uri="/dir/index.html", algorithm=\(algorithm), \
                nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", nc=00000001, \
                cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", qop=auth, response="\(response)", opaque="x"
                """)
        }
        let md5 = try #require(answer("MD5", "8ca523f5e9506fed4657c9700eebdbec"))
        #expect(md5.username == "Mufasa" && md5.isAuthentic(password: "Circle of Life", method: "GET") == true)
        #expect(md5.isAuthentic(password: "Circle of Life", method: "POST") == false)
        #expect(answer("SHA-256", "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1")?
            .isAuthentic(password: "Circle of Life", method: "GET") == true)
        let old = HTTPAuthentication("Digest username=\"Mufasa\", realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"/dir/index.html\", qop=auth, nc=00000001, cnonce=\"0a4f113b\", response=\"6629fae49393a05397450978507c4ef1\"")
        #expect(old?.isAuthentic(password: "Circle Of Life", method: "GET") == true)
        let basic = try #require(HTTPAuthentication("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")?.basicCredentials)
        #expect(basic == ("Aladdin", "open sesame"))
        #expect(HTTPAuthentication("Bearer mF_9.B5f-4.1JqM=")?.bearerToken == "mF_9.B5f-4.1JqM=")
        // RFC 9110 §11.6.1.
        let list = HTTPAuthentication.parseList("Basic realm=\"simple\", Newauth realm=\"apps\", type=1, title=\"Login to \\\"apps\\\"\", Negotiate")
        #expect(list.map(\.scheme) == ["Basic", "Newauth", "Negotiate"] && list[1].parameters["title"] == "Login to \"apps\"")
    }

    @Test("the SDP example of RFC 8866 §5, and lines of RFC 4568 and RFC 8839")
    func sessionDescription() throws {
        let text = """
            v=0\r\no=jdoe 3724394400 3724394405 IN IP4 198.51.100.1\r\ns=Call to John Smith\r\ni=SDP Offer #1\r
            c=IN IP4 198.51.100.1\r\nt=0 0\r\na=setup:active\r\nm=audio 49170 RTP/AVP 0\r\nm=audio 49180 RTP/AVP 0\r
            m=video 51372 RTP/AVP 99\r\nc=IN IP6 2001:db8::2\r\na=rtpmap:99 h263-1998/90000\r
            a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4\r
            a=candidate:1 1 UDP 2130706431 203.0.113.141 8998 typ host\r\na=sendonly\r

            """
        let session = try SessionDescription.parse(Data(text.utf8))
        #expect(session.origin?.version == 3724394405 && session.name == "Call to John Smith" && session.media.count == 3)
        #expect(session.media.map(\.address) == ["198.51.100.1", "198.51.100.1", "2001:db8::2"])
        let video = session.media[2]
        #expect(video.formats == [.init(payloadType: 99, encoding: "h263-1998", clockRate: 90000, channels: nil, parameters: nil)])
        #expect(video.cryptos.first?.key.count == 30 && video.candidates.first?.port == 8998 && video.setup == "active")
        #expect(video.direction == .sendOnly && session.media[0].direction == .sendReceive)
        #expect(throws: (any Error).self) { try SessionDescription.parse(Data("o=a\r\n".utf8)) }
    }

    @Test("a call of RFC 3665 §3.1 and other fields of SIP")
    func sip() throws {
        func parse(_ text: String) throws -> SIP { try #require(try SIPDecoder().decode(Data(text.utf8)).layer as? SIP) }
        let invite = try parse("""
            INVITE sip:bob@biloxi.example.com SIP/2.0\r
            Via: SIP/2.0/TCP client.atlanta.example.com:5060;branch=z9hG4bK74bf9\r
             ;received=192.0.2.101\r
            From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl\r
            To: "Bob, <the> Builder" <sip:bob:pw@[2001:db8::1]:5070;transport=tcp>\r
            CSeq: 1 INVITE\r
            Content-Type: application/sdp\r
            \r
            v=0\r\no=alice 2890844526 2890844526 IN IP4 client.atlanta.example.com\r\ns=-\r\nc=IN IP4 192.0.2.101\r
            t=0 0\r\nm=audio 49172 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r

            """)
        let via = try #require(invite.vias.first)
        #expect(via.transport == "TCP" && via.port == 5060 && via.branch == "z9hG4bK74bf9" && via.parameters["received"] == "192.0.2.101")
        #expect(invite.fromAddress?.tag == "9fxced76sl" && invite.fromAddress?.user == "alice")
        #expect(invite.toAddress?.name == "Bob, <the> Builder" && invite.toAddress?.host == "[2001:db8::1]" && invite.toAddress?.user == "bob")
        #expect(try #require(invite.sequence) == (1, "INVITE") && invite.sessionDescription?.media.first?.formats.first?.encoding == "PCMU")
        #expect(invite.registration == nil)

        func register(_ lines: String) throws -> SIP.Registration? { try parse("REGISTER sip:x SIP/2.0\r\n\(lines)\r\n").registration }
        #expect(try register("") == .query)
        #expect(try register("m: *\r\nExpires: 0\r\n") == .removal([SIPAddress("*")!]))
        guard case .bindings(let contacts)? = try register("Contact: <sip:a@b,c>;expires=0, sip:d@e;expires=60\r\n") else {
            Issue.record("no bindings")
            return
        }
        #expect(contacts.map(\.uri) == ["sip:a@b,c", "sip:d@e"] && contacts[1].parameters == ["expires": "60"])
        // RFC 3842 §5.2 and RFC 3420.
        let summary = try parse("NOTIFY sip:a SIP/2.0\r\nEvent: message-summary\r\nc: application/simple-message-summary\r\n\r\nMessages-Waiting: yes\r\nMessage-Account: sip:alice@vmail.example.com\r\nVoice-Message: 2/8 (0/2)\r\n")
        #expect(summary.messageSummary?.counts["voice-message"] == .init(new: 2, old: 8, urgentNew: 0, urgentOld: 2))
        let fragment = try parse("NOTIFY sip:a SIP/2.0\r\nContent-Type: message/sipfrag;version=2.0\r\n\r\nSIP/2.0 603 Declined\r\n")
        #expect(fragment.fragment == .response(version: "SIP/2.0", statusCode: 603, reason: "Declined"))
        let presence = try parse("NOTIFY sip:a SIP/2.0\r\nContent-Type: application/pidf+xml\r\n\r\n<p:presence><p:tuple id='x'><p:status><p:basic>closed</p:basic></p:status></p:tuple></p:presence>")
        #expect(presence.presence == ["x": false])
    }

    @Test("an HTTP connection with chunks, a late response, and a switch to WebSocket")
    func http() throws {
        let turns: [(Bool, String)] = [
            (false, "GET /a HTTP/1.1\r\nHost: x\r\n\r\nHEAD /b HTTP/1.1\r\n\r\nPOST /c HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n"),
            (true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX: y\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n"),
            (false, "abcGET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"),
            (true, "HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 101 S\r\nUpgrade: websocket\r\n\r\n\u{1}\u{2}hi"),
        ]
        func show(_ events: [HTTPConnection.Event]) -> [String] {
            var result = [String]()
            for event in events {
                let text: String
                switch event.content {
                case .head(let message, _):
                    switch message.kind {
                    case .request(let method, _, _): text = method
                    case .response(_, let status, _): text = "\(status)"
                    }
                case .data(let bytes):
                    // Parts of one body may arrive in any number of pieces.
                    if let last = result.last, last.hasPrefix("\(event.exchange) data ") {
                        result[result.count - 1] += String(decoding: bytes, as: UTF8.self)
                        continue
                    }
                    text = "data " + String(decoding: bytes, as: UTF8.self)
                case .chunkExtension(let value): text = "extension " + value
                case .end(let trailers): text = "end\(trailers.map(\.name).joined())"
                case .webSocket(let frame): text = "frame \(frame.text ?? "")"
                case .tunnel(let bytes): text = "tunnel \(bytes.count)"
                case .unreadable: text = "unreadable"
                }
                result.append("\(event.exchange) \(text)")
            }
            return result
        }
        var (whole, bytewise) = (HTTPConnection(), HTTPConnection())
        let found = show(turns.flatMap { whole.receive(Data($0.1.utf8), fromServer: $0.0) })
        #expect(found == [
            "0 GET", "0 end", "1 HEAD", "1 end", "2 POST", "0 200", "0 extension a=1", "0 data Wikipedia", "0 endX", "1 200", "1 end",
            "2 100", "2 end", "2 data abc", "2 end", "3 GET", "3 end", "2 204", "2 end", "3 101", "3 end", "3 frame hi",
        ])
        #expect(show(turns.flatMap { turn in Data(turn.1.utf8).flatMap { bytewise.receive(Data([$0]), fromServer: turn.0) } }) == found)
        var tunnel = HTTPConnection()
        _ = tunnel.receive(Data("CONNECT a:1 HTTP/1.1\r\n\r\n".utf8), fromServer: false)
        #expect(show(tunnel.receive(Data([1, 2]), fromServer: false)) == [])
        #expect(show(tunnel.receive(Data("HTTP/1.1 200 OK\r\n\r\n\0".utf8), fromServer: true)) == ["0 200", "0 end", "0 tunnel 1", "0 tunnel 2"])
        #expect(show(tunnel.receive(Data([3]), fromServer: false)) == ["0 tunnel 1"])
    }

    @Test("fields and bodies of HTTP")
    func httpFields() throws {
        func parse(_ lines: String) throws -> HTTPMessage {
            guard case .message(let message) = HTTPFramer.parse(Data("HTTP/1.1 200 OK\r\n\(lines)\r\n\r\n".utf8)) else { throw DecodingError.malformed("no HTTP") }
            return message
        }
        // RFC 6265 §3.1.
        let cookie = try #require(HTTPSetCookie("SID=31d4d96e407aad42; Path=/; Secure; HttpOnly; Max-Age=60"))
        #expect(cookie.name == "SID" && cookie.path == "/" && cookie.isSecure && cookie.isHTTPOnly && cookie.maximumAge == 60)
        #expect(try parse("Cookie: SID=31d4; lang=en-US").cookies.map(\.name) == ["SID", "lang"])
        // RFC 9110 §14.1.2, §14.4 and §12.5.1.
        #expect(HTTPByteRange.parse("bytes=0-0,500-,-1") == [.range(0...0), .from(500), .last(1)])
        #expect(HTTPByteRange.parse("bytes=5-1") == nil && HTTPByteRange.parse("lines=1-2") == nil)
        #expect(HTTPContentRange("bytes 42-1233/1234")?.range == 42...1233 && HTTPContentRange("bytes */1234")?.size == 1234)
        #expect(HTTPPreference.parseList("text/plain; q=0.5, text/html, text/x-dvi; q=0.8, text/x-c").map(\.value) == ["text/html", "text/x-c", "text/x-dvi", "text/plain"])
        #expect(HTTPForm(urlEncoded: "a=1+2&b=%C3%BC&c").fields.map(\.text) == ["1 2", "ü", ""])
        // Written by Python's zlib: the same text in three forms.
        let text = Data("hello hello".utf8)
        for (coding, bytes) in [
            ("gzip", "1f8b08000000000002ffcb48cdc9c957c800910040a62d010b000000"), ("deflate", "789ccb48cdc9c957c800910019910449"),
            ("deflate", "cb48cdc9c957c8009100"),
        ] { #expect(try parse("Content-Encoding: \(coding)").decodedBody(hexBytes(bytes)) == text) }
        #expect(try parse("Content-Encoding: br").decodedBody(text) == nil && parse("X: y").decodedBody(text) == text)
        // The first stream of WHATWG HTML §9.2.6.
        let events = ServerSentEvent.parse(Data(": test stream\n\ndata: first event\nid: 1\n\ndata:second event\r\nid\r\n\r\nevent: add\ndata:  third\ndata\n\ndata: more".utf8))
        #expect(events.events.map(\.data) == ["first event", "second event", " third\n"] && events.events.map(\.id) == ["1", "", nil])
        #expect(events.events[2].name == "add" && events.bytesConsumed == 95)
    }

    @Test("ftplib talks to pyftpdlib")
    func ftp() throws {
        var connection = FTPConnection()
        let events = MailFixture.ftp.flatMap { connection.receive(Data($0.bytes.utf8), fromServer: $0.fromServer) }
        var (data, replies) = ([FTPDataConnection](), [(FTPReply, FTPCommand?)]())
        for event in events {
            switch event {
            case .dataConnection(let item): data.append(item)
            case .reply(let reply, let command): replies.append((reply, command))
            case .command: break
            default: Issue.record("unexpected \(event)")
            }
        }
        #expect(connection.username == "alice")
        #expect(data.map(\.command.verb) == ["RETR", "MLSD", "LIST", "STOR"])
        #expect(data.map(\.isPassive) == [true, true, true, false] && data.map(\.isBinary) == [true, false, false, true])
        #expect(data.map(\.restartOffset) == [6, 0, 0, 0] && data.allSatisfy { $0.address == "127.0.0.1" && $0.port > 1023 })
        let features = try #require(replies.first { $0.1?.verb == "FEAT" }?.0.features)
        #expect(features["REST"] == "STREAM" && features["MLST"]?.hasPrefix("type*;") == true && features.count == 9)
        let entry = try #require(replies.first { $0.1?.verb == "MLST" }.flatMap { FTPListEntry.parseFacts($0.0.lines.joined(separator: "\n")).first })
        #expect(entry.name == "/b.txt" && entry.size == 1 && entry.isDirectory == false)
        #expect(replies.last?.0.code == 221)
    }

    @Test("addresses in EPRT (RFC 2428 §2) and lists of files")
    func ftpParts() throws {
        #expect(try #require(FTPMessage.command(verb: "EPRT", argument: "|1|132.235.1.2|6275|", consumed: 0).extendedEndpoint) == ("132.235.1.2", 6275))
        #expect(FTPMessage.command(verb: "EPRT", argument: "|2|1080::8:800:200C:417A|5282|", consumed: 0).extendedEndpoint?.port == 5282)
        let list = FTPListEntry.parseUnixList("total 8\r\n-rw-r--r--   1 ftp  ftp  1200 Nov 14 22:13 my report.txt\r\nlrwxrwxrwx 1 a b 3 Jan  1  2023 l -> x\r\ndrwxr-xr-x 2 a b 64 Jan 1 2023 d\r\n")
        #expect(list.map(\.name) == ["my report.txt", "l", "d"] && list.map(\.isDirectory) == [false, false, true] && list[1].facts["target"] == "x")
    }

    @Test("every type of the RESP3 specification")
    func resp() {
        func parse(_ text: String) -> RESPValue? {
            let bytes = Data(text.utf8)
            for count in 0..<bytes.count { #expect(RESPFramer.parse(bytes.prefix(count)) == .incomplete) }
            guard case .value(let value, bytes.count) = RESPFramer.parse(bytes) else { return nil }
            return value
        }
        #expect(parse("$-1\r\n") == .null(.bulkString) && parse("*-1\r\n") == .null(.array) && parse("_\r\n") == .null(.null))
        #expect(parse("(3492890328409238509324850943850943825024385\r\n") == .bigNumber("3492890328409238509324850943850943825024385"))
        #expect(parse("!21\r\nSYNTAX invalid syntax\r\n")?.errorCode == "SYNTAX")
        #expect(parse("=15\r\ntxt:Some string\r\n") == .verbatimString(format: "txt", text: "Some string"))
        #expect(parse("%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n") == .map([
            .init(key: .simpleString("first"), value: .integer(1)), .init(key: .simpleString("second"), value: .integer(2)),
        ]))
        #expect(parse("~2\r\n+orange\r\n#t\r\n") == .set([.simpleString("orange"), .boolean(true)]))
        #expect(parse("|1\r\n+key-popularity\r\n%1\r\n$1\r\na\r\n,0.1923\r\n*2\r\n:2039123\r\n:9543892\r\n") == .attribute(
            [.init(key: .simpleString("key-popularity"), value: .map([.init(key: .bulkString(Data("a".utf8)), value: .double(0.1923))]))],
            .array([.integer(2039123), .integer(9543892)])))
        #expect(parse(">4\r\n+pubsub\r\n+message\r\n+somechannel\r\n+this is the message\r\n") != nil)
        #expect(parse("$?\r\n;4\r\nHell\r\n;5\r\no wor\r\n;1\r\nd\r\n;0\r\n") == .bulkString(Data("Hello word".utf8)))
        #expect(parse("*?\r\n:1\r\n:2\r\n.\r\n") == .array([.integer(1), .integer(2)]))
        #expect(parse(">2\r\n$10\r\ninvalidate\r\n*1\r\n$3\r\nfoo\r\n")?.invalidatedKeys == ["foo"])
        #expect(parse(">2\r\n$10\r\ninvalidate\r\n_\r\n")?.invalidatedKeys == [])
        let message = parse("*4\r\n$8\r\npmessage\r\n$2\r\na*\r\n$2\r\nab\r\n$1\r\nx\r\n")?.publication
        #expect(message?.channel == "ab" && message?.pattern == "a*" && message?.payload == Data("x".utf8))
        for bad in ["(1.5\r\n", "=2\r\nab\r\n", "%-1\r\n", "|x\r\n", "!-1\r\n", "%?\r\n:1\r\n.\r\n"] { #expect(RESPFramer.parse(Data(bad.utf8)) == .malformed) }
        let line = RESPFramer.parseCommand(Data("SET key \"a b\\x41\\n\" 'c d' \r\nPING".utf8))
        #expect(line.isInline && line.result == .value(.array(["SET", "key", "a bA\n", "c d"].map { .bulkString(Data($0.utf8)) }), consumed: 28))
        #expect(RESPFramer.parseCommand(Data("GET \"a\r\n".utf8)).result == .malformed)
    }

    private func flow(_ bytes: Data) throws -> NetFlow { try #require(try NetFlowDecoder().decode(bytes).layer as? NetFlow) }

    @Test("NetFlow 5 records with times, and the gap between two messages")
    func netflow5() throws {
        func message(_ sequence: String) throws -> NetFlow {
            try flow(hexBytes("0005 0001 0036ee80 65920080 1dcd6500 \(sequence) 0102 4064" + "c0000201 c6330002 0a0000fe 0001 0002"
                + "0000000a 000005dc 0036e000 0036e800 c350 01bb 00 1b 06 48 fc00 fc01 18 10 0000"))
        }
        let first = try message("00000007")
        #expect(first.engine == 0x0102 && first.sampling == 0x4064 && first.unixNanoseconds == 500_000_000)
        let record = try #require(first.records.first)
        #expect(record.firstUptimeMilliseconds == 0x36e000 && record.lastUptimeMilliseconds == 0x36e800 && record.typeOfService == 0x48)
        #expect(record.sourceAS == 64512 && record.destinationAS == 64513 && record.sourcePrefixLength == 24 && record.destinationPrefixLength == 16)
        var session = NetFlowSession()
        #expect(try session.receive(first).missedCount == nil && session.receive(message("00000008")).missedCount == 0)
        #expect(try session.receive(message("0000000c")).missedCount == 3 && session.templateCount == 0)
    }

    @Test("NetFlow 9 records that Scapy wrote")
    func netflow9() throws {
        var session = NetFlowSession()
        let message = try flow(hexBytes(MailFixture.netflow9))
        #expect(message.observationDomainID == 9)
        let contents = try session.receive(message)
        #expect(contents.templates.map(\.id) == [256] && contents.records.count == 2 && contents.unknownSets.isEmpty)
        let record = try #require(contents.records.first)
        #expect(record["sourceIPv4Address"] == .ipv4(IPv4Address(192, 0, 2, 1)) && record["sourceTransportPort"] == .unsigned(443))
        #expect(record["octetDeltaCount"] == .unsigned(1234) && record["interfaceName"] == .text("eth0"))
        #expect(record["sourceMacAddress"] == .mac(MACAddress(string: "00:11:22:33:44:55")!))
        #expect(try session.receive(flow(hexBytes(MailFixture.netflow9))).missedCount == UInt32.max)
        let options = try session.receive(flow(hexBytes(MailFixture.netflow9Options)))
        #expect(options.templates.first?.scopeCount == 1 && options.templates.first?.fields.count == 3)
    }

    @Test("IPFIX sets of RFC 7011 appendix A, with fields of a company, lists and both directions")
    func ipfix() throws {
        func message(_ sequence: UInt32, _ sets: String) throws -> NetFlow {
            let body = hexBytes(sets)
            var bytes = Data([0, 10, UInt8((body.count + 16) >> 8), UInt8((body.count + 16) & 0xFF), 0, 0, 0, 1])
            bytes += [0, 0, UInt8(sequence >> 8), UInt8(sequence & 0xFF), 0, 0, 0, 1]
            return try flow(bytes + body)
        }
        var session = NetFlowSession()
        let first = try session.receive(message(0, """
            0002001c 01000005 00080004 000c0004 000f0004 00020004 00010004
            01000040 c000020c c00002fe c0000201 00001391 00518c81 c000021b c0000217 c0000202 000002ec 0005ef46
            c0000238 c0000241 c0000203 00000005 00001986
            """))
        #expect(first.records.map { $0["octetDeltaCount"] } == [.unsigned(5344385), .unsigned(388934), .unsigned(6534)])
        #expect(first.records[1]["ipNextHopIPv4Address"] == .ipv4(IPv4Address(192, 0, 2, 2)))
        // An element of a company, text of any length, a reversed counter, a time, and a list of ports.
        let second = try session.receive(message(5, """
            0002002a 01010006 800f0004 00007ed9 0060ffff 80010004 00007279 00980008 0123ffff 00040001 0000
            0101002f 00000007 03616263 00000009 0000018bcfe56800 0b 03 0007 0002 0050 01bb 0000 06 00000000 000000000000
            """))
        #expect(second.missedCount == 2)
        let record = try #require(second.records.first)
        #expect(record.fields[0].enterprise == 0x7ed9 && record.fields[0].value == .bytes(hexBytes("00000007")))
        #expect(record["applicationName"] == .text("abc") && record.reverse("octetDeltaCount") == .unsigned(9) && record["octetDeltaCount"] == nil)
        #expect(record["flowStartMilliseconds"] == .time(0x018b_cfe5_6800 * 1_000_000))
        #expect(record["basicList"] == .list([.unsigned(80), .unsigned(443), .unsigned(0)]))
        // Options, a set without a template, and a template that the exporter takes back.
        let third = try session.receive(message(6, "00030012 01020002 0001 008d0004 00290002 0102000a 00000001 0145 01ff0006 0000 00020008 01000000"))
        #expect(third.records.first?.isOptions == true && third.records.first?["exportedMessageTotalCount"] == .unsigned(0x145))
        #expect(third.unknownSets == [0x1FF] && third.withdrawnTemplates == [256] && session.template(256, domain: 1) == nil)
        let bytes = try message(1, "01ff0004").layerContents
        #expect(try NetFlow.parse(stream: bytes + bytes)?.bytesConsumed == 20 && NetFlow.parse(stream: bytes.dropLast()) == nil)
        #expect(throws: (any Error).self) { try session.receive(message(1, "01ff0003")) }
    }
}
