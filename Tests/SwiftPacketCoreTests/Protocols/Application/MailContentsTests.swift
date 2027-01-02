import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Mail messages and connections")
struct MailContentsTests {
    @Test("text up to a line with one dot, however it is cut")
    func dotTerminated() throws {
        let cases: [(String, String?, Int)] = [
            (".\r\nrest", "", 0), ("a\r\n.\r\n", "a\r\n", 0), ("..\r\n...\r\na.\r\n.\r\n.", ".\r\n..\r\na.\r\n", 2),
            ("a\n.\n.\r\n", "a\n\n", 1), ("a.\r\n", nil, 0), ("a\r\n.\r", nil, 0), ("", nil, 0),
        ]
        for (text, content, escaped) in cases {
            let whole = Data(text.utf8)
            let found = DotTerminatedText.parse((Data([1, 2]) + whole).dropFirst(2))
            #expect(found?.content == content.map { Data($0.utf8) } && (found?.escapedLineCount ?? 0) == escaped, "\(text.debugDescription)")
            // A search that goes on after more bytes finds the same.
            for count in 0..<(found?.bytesConsumed ?? 0) {
                var progress = 0
                #expect(DotTerminatedText.parse(whole.prefix(count), from: &progress) == nil)
                #expect(DotTerminatedText.parse(whole, from: &progress) == found, "\(text.debugDescription) \(count)")
            }
        }
    }

    @Test("a message with parts in parts and a message in a message")
    func nested() throws {
        let message = MIMEEntity(MailFixture.data(MailFixture.nestedMail))
        #expect(message.subject == "日本語 と English")
        #expect(message.contentType.value == "multipart/mixed" && message.isComplete)
        #expect(message.allParts.map(\.contentType.value) == [
            "multipart/mixed", "multipart/alternative", "text/plain", "multipart/related", "text/html", "image/png",
            "message/rfc822", "text/plain",
        ])
        let plain = message.parts[0].parts[0]
        #expect(plain.text == "plain =\r\n" + String(repeating: "long ", count: 30) + "ö\r\n")
        let image = message.parts[0].parts[1].parts[1]
        #expect(image.body == Data([0x89, 0x50, 0x4E, 0x47]) && image.contentID == "i@x")
        let inner = try #require(message.parts[1].enclosedMessage.first)
        #expect(message.parts[1].isAttachment && inner.subject == "Inner" && inner.text == "café\r\n")
    }

    @Test("header values with parameters of RFC 2231")
    func parameters() {
        // The examples of RFC 2231 §3 and §4.1.
        let url = MIMEValue("message/external-body; access-type=URL; URL*0=\"ftp://\"; URL*1=\"cs.utk.edu/pub/moore/bulk-mailer/bulk-mailer.tar\"")
        #expect(url["URL"] == "ftp://cs.utk.edu/pub/moore/bulk-mailer/bulk-mailer.tar")
        let title = MIMEValue(
            "application/x-stuff; title*0*=us-ascii'en'This%20is%20even%20more%20; title*1*=%2A%2A%2Afun%2A%2A%2A%20; title*2=\"isn't it!\"")
        #expect(title["title"] == "This is even more ***fun*** isn't it!")
        #expect(MIMEValue("a/b; x=\"1;\\\"2\"; X=3").parameters == ["x": "1;\"2"])
    }

    @Test("encoded words of RFC 2047")
    func encodedWords() {
        #expect(MIMEText.headerText("=?ISO-8859-1?Q?a?=") == "a")
        #expect(MIMEText.headerText("=?ISO-8859-1?Q?a?= b") == "a b")
        #expect(MIMEText.headerText("=?ISO-8859-1?Q?a?=  =?ISO-8859-1?Q?b?=") == "ab")
        #expect(MIMEText.headerText("=?ISO-8859-1?Q?a_b?=") == "a b")
        #expect(MIMEText.headerText("=?ISO-8859-1?B?SWYgeW91IGNhbiByZWFkIHRoaXMgeW8=?= =?ISO-8859-2?B?dSB1bmRlcnN0YW5kIHRoZSBleGFtcGxlLg==?=")
            == "If you can read this you understand the example.")
        // One letter over two words.
        #expect(MIMEText.headerText("=?utf-8?q?=C3?= =?utf-8?q?=BC?=") == "ü")
        #expect(MIMEText.headerText("=?x a=? =?utf-8?z?a?=") == "=?x a=? =?utf-8?z?a?=")
    }

    @Test("addresses with names, groups, comments and routes")
    func addresses() {
        // From RFC 5322 appendix A.1.2, A.1.3 and A.5.
        let list = MailAddress.parseList("\"Joe Q. Public\" <john.q.public@example.com>, <boss@nil.test>, \"Giant; \\\"Big\\\" Box\" <sysservices@example.net>, jdoe@one.test")
        #expect(list.map(\.address) == ["john.q.public@example.com", "boss@nil.test", "sysservices@example.net", "jdoe@one.test"])
        #expect(list.map(\.name) == ["Joe Q. Public", nil, "Giant; \"Big\" Box", nil])
        let group = MailAddress.parseList("A Group:Ed Jones <joe@where.test>,John <jdoe@one.test>;, Undisclosed recipients:;")
        #expect(group.map(\.group) == ["A Group", "A Group"] && group.map(\.name) == ["Ed Jones", "John"])
        #expect(MailAddress.parseList("pete@silly.test (Pete, of course)") == [MailAddress(name: "Pete, of course", address: "pete@silly.test")])
        #expect(MailAddress.parseList("Mary <@node.test,@other.test:mary@example.net>").first?.address == "mary@example.net")
    }

    @Test("DKIM body hashes of dkimpy, and a changed body")
    func dkim() throws {
        for text in [MailFixture.relaxedMail, MailFixture.simpleMail] {
            let message = MIMEEntity(MailFixture.data(text))
            let signature = try #require(message.header("DKIM-Signature").flatMap(DKIMSignature.init))
            #expect(signature.domain == "example.com" && signature.selector == "sel" && signature.algorithm == "rsa-sha256")
            #expect(signature.signature.count == 128 && signature.headerNames.prefix(3) == ["from", "to", "subject"])
            #expect(signature.matchesBody(of: message) == true)
            #expect(signature.matchesBody(of: MIMEEntity(message.source + Data("x\r\n".utf8))) == false)
        }
        // RFC 6376 §3.4.5 and §3.4.4.
        #expect(DKIMSignature.canonical(Data(" C \r\nD \t E\r\n\r\n\r\n".utf8), relaxed: true) == Data(" C\r\nD E\r\n".utf8))
        #expect(DKIMSignature.canonical(Data(), relaxed: false) == Data("\r\n".utf8))
    }

    @Test("the armor in RFC 4880 §6.6 has the right checksum")
    func armor() throws {
        let text = """
            -----BEGIN PGP MESSAGE-----
            Version: OpenPrivacy 0.99

            yDgBO22WxBHv7O8X7O/jygAEzol56iUKiXmV+XmpCtmpqQUKiQrFqclFqUDBovzS
            vBSFjNSiVHsuAA==
            =njUN
            -----END PGP MESSAGE-----
            """
        let armor = try #require(PGPArmor.parse(Data(text.utf8)))
        #expect(armor.label == "PGP MESSAGE" && armor.headers.first?.value == "OpenPrivacy 0.99")
        #expect(armor.content.count == 58 && armor.isChecksumValid == true)
    }

    @Test("logins from the documents about their mechanisms")
    func logins() throws {
        func exchange(_ name: String, _ initial: String?, _ steps: [(String, String)]) -> SASLExchange {
            var result = SASLExchange(mechanism: name, initialResponse: initial.map { Data($0.utf8) })
            for (challenge, answer) in steps {
                result.add(Data(challenge.utf8).base64EncodedString(), fromServer: true)
                result.add(Data(answer.utf8).base64EncodedString(), fromServer: false)
            }
            return result
        }
        // RFC 2195 §2.
        let cram = exchange("CRAM-MD5", nil, [("<1896.697170952@postoffice.reston.mci.net>", "tim b913a602c7eda7a495b4e6e7334d3890")])
        #expect(cram.username == "tim" && cram.isAuthentic(password: "tanstaaftanstaaf") == true)
        #expect(cram.isAuthentic(password: "other") == false)
        // RFC 7677 §3.
        let scram = exchange("scram-sha-256", "n,,n=user,r=rOprNGfwEbeRWgbNEkqO", [(
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "c=biws,r=x,p=y")])
        #expect(scram.username == "user" && scram.scramParameters?.iterations == 4096 && scram.scramParameters?.salt.count == 16)
        // RFC 4616 §4.
        let plain = exchange("PLAIN", "Ursel\0Kurt\0xipj3plmq", [])
        #expect(plain.authorizationIdentity == "Ursel" && plain.username == "Kurt" && plain.password == "xipj3plmq")
        // RFC 7628 §4.1.
        let token = exchange("OAUTHBEARER", "n,a=user@example.com,\u{1}host=server.example.com\u{1}port=143\u{1}auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\u{1}\u{1}", [])
        #expect(token.username == "user@example.com" && token.bearerToken == "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==")
    }

    @Test("smtplib talks to aiosmtpd")
    func smtp() throws {
        var connection = SMTPConnection()
        var events = [SMTPConnection.Event]()
        // One byte at a time must give the same events.
        for turn in MailFixture.smtp {
            for byte in Data(turn.bytes.utf8) { events += connection.receive(Data([byte]), fromServer: turn.fromServer) }
        }
        var whole = SMTPConnection()
        #expect(MailFixture.smtp.flatMap { whole.receive(Data($0.bytes.utf8), fromServer: $0.fromServer) } == events)
        var (commands, messages, replies) = ([SMTPCommand](), [SMTPConnection.Message](), [(SMTPReply, SMTPConnection.Subject)]())
        for event in events {
            switch event {
            case .command(let command): commands.append(command)
            case .message(let message): messages.append(message)
            case .reply(let reply, let subject): replies.append((reply, subject))
            case .login(let login, let isAccepted): #expect(login.username == "alice" && login.password == "secret" && isAccepted)
            case .startTLS, .unreadable: Issue.record("unexpected \(event)")
            }
        }
        #expect(commands.map(\.verb) == ["EHLO", "AUTH", "MAIL", "RCPT", "RCPT", "DATA", "MAIL", "RCPT", "RSET", "QUIT"])
        #expect(commands[2].mailbox == "zoe@example.com" && commands[2].parameters["SIZE"] != nil)
        #expect(replies[0].1 == .connection && replies[1].0.extensions["AUTH"] == ["LOGIN", "PLAIN"])
        #expect(replies.contains { $0.0.enhancedCode == "5.1.1" && $0.1 == .command(commands[4]) })
        #expect(replies.contains { $0.0.enhancedCode == "2.0.0" && $0.1 == .message })
        let message = try #require(messages.first)
        #expect(messages.count == 1 && message.escapedLineCount == 2)
        #expect(message.entity.subject == "Grüße aus Zürich, mit einem langen Betreff über mehrere Zeilen 🎉")
        #expect(message.entity.addresses("From") == [MailAddress(name: "Zoë", address: "zoe@example.com")])
        #expect(message.entity.addresses("To").map(\.name) == ["Doe, John", nil])
        #expect(message.entity.parts[0].text == "Hello\r\n.dot\r\n..two\r\nüber\r\n")
        #expect(message.entity.parts[1].fileName == "größe.bin" && message.entity.parts[1].body == Data([0, 1, 2]) + Data("data".utf8))
    }

    @Test("parts of a message with BDAT, and what follows STARTTLS")
    func smtpExtensions() throws {
        var connection = SMTPConnection()
        func send(_ text: String, _ connection: inout SMTPConnection) -> [SMTPConnection.Event] { connection.receive(Data(text.utf8), fromServer: false) }
        func answer(_ text: String, _ connection: inout SMTPConnection) -> [SMTPConnection.Event] { connection.receive(Data(text.utf8), fromServer: true) }
        _ = answer("220 a\r\n", &connection)
        _ = send("MAIL FROM:<\"a>b\"@x> BODY=BINARYMIME\r\nBDAT 3\r\nab\nBDAT 2 LA", &connection)
        let last = send("ST\r\nc\n", &connection)
        #expect(last.contains(.message(.init(content: Data("ab\nc\n".utf8), escapedLineCount: 0, chunkCount: 2))))
        #expect(SMTPCommand(verb: "mail", argument: "FROM:<\"a>b\"@x> BODY=8BITMIME").mailbox == "\"a>b\"@x")
        _ = answer("250 a\r\n250 b\r\n250 c\r\n", &connection)
        _ = send("STARTTLS\r\n", &connection)
        #expect(answer("220 go\r\n", &connection).last == .startTLS)
        // Inside TLS the client begins again.
        #expect(send("NOOP\r\n", &connection) == [.command(SMTPCommand(verb: "NOOP", argument: ""))])
        #expect(answer("250 2.0.0 ok\r\n", &connection) == [.reply(SMTPReply(code: 250, lines: ["2.0.0 ok"]), to: .command(SMTPCommand(verb: "NOOP", argument: "")))])
        // A refused DATA command brings no message.
        #expect(send("DATA\r\nQUIT\r\n", &connection).count == 1)
        #expect(answer("503 no\r\n", &connection).count == 2)
    }

    @Test("a POP3 session with lists, a message and the APOP digest of RFC 1939")
    func pop3() throws {
        var connection = POP3Connection()
        var responses = [POP3Response]()
        func turn(_ fromServer: Bool, _ text: String) {
            for event in connection.receive(Data(text.utf8), fromServer: fromServer) {
                switch event {
                case .response(let response): responses.append(response)
                case .command(let command) where command.verb == "APOP": #expect(connection.isAuthentic(command, password: "tanstaaf") == true)
                case .unreadable: Issue.record("unreadable")
                default: break
                }
            }
        }
        turn(true, "+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us>\r\n")
        turn(false, "APOP mrose c4c9334bac560ecc979e58001b3e22fb\r\n")
        turn(true, "+OK maildrop has 1 message (369 octets)\r\n")
        turn(false, "STAT\r\nLIST\r\nLIST 2\r\nUIDL\r\nRETR 1\r\nRETR 9\r\n")
        turn(true, "+OK 2 320\r\n+OK 2 messages (320 octets)\r\n1 120\r\n2 200\r\n.\r\n+OK 2 200\r\n+OK\r\n1 whqtswO00WBw418f9t5JxYwZ\r\n.\r\n")
        turn(true, "+OK\r\nSubject: a\r\n\r\n..x\r\n.")
        #expect(responses.count == 6)
        turn(true, "\r\n-ERR [SYS/TEMP] no\r\n")
        try #require(responses.count == 8)
        #expect(try #require(responses[2].mailbox) == (2, 320))
        #expect(responses[3].sizes == [1: 120, 2: 200] && responses[4].sizes == [2: 200])
        #expect(responses[5].identifiers == [1: "whqtswO00WBw418f9t5JxYwZ"])
        #expect(responses[6].message?.encodedBody == Data(".x\r\n".utf8) && responses[6].content?.escapedLineCount == 1)
        #expect(!responses[7].isOK && responses[7].code == "SYS/TEMP")
    }

    /// Gives the response lines of one server to a new connection.
    private func imap(_ text: String) -> [IMAPResponse] {
        var connection = IMAPConnection()
        return connection.receive(Data(text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\n", with: "\r\n").utf8), fromServer: true)
            .compactMap { if case .response(let response) = $0 { return response } else { return nil } }
    }

    @Test("the FETCH response of RFC 9051 §8, and the body structure of §7.5.2")
    func imapFetch() throws {
        let line = "* 12 FETCH (FLAGS (\\Seen) INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" RFC822.SIZE 4286 ENVELOPE ("
            + "\"Wed, 17 Jul 1996 02:23:25 -0700 (PDT)\" \"IMAP4rev2 WG mtg summary and minutes\" "
            + "((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) ((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) "
            + "((\"Terry Gray\" NIL \"gray\" \"cac.washington.edu\")) ((NIL NIL \"imap\" \"cac.washington.edu\")) "
            + "((NIL NIL \"minutes\" \"CNRI.Reston.VA.US\") (\"John Klensin\" NIL \"KLENSIN\" \"MIT.EDU\")) NIL NIL "
            + "\"<B27397-0100000@cac.washington.ed>\") BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 3028 92))\r\n"
        let fetch = try #require(imap(line).first?.fetch)
        #expect(fetch.number == 12 && fetch.flags == ["\\Seen"] && fetch.size == 4286)
        #expect(fetch.envelope?.from == [MailAddress(name: "Terry Gray", address: "gray@cac.washington.edu")])
        #expect(fetch.envelope?.cc.map(\.address) == ["minutes@CNRI.Reston.VA.US", "KLENSIN@MIT.EDU"] && fetch.envelope?.bcc == [])
        #expect(fetch.envelope?.messageID == "<B27397-0100000@cac.washington.ed>" && fetch.envelope?.inReplyTo == nil)
        #expect(fetch.structure?.type == "text/plain" && fetch.structure?.lineCount == 92)
        let parts = "* 1 FETCH (BODY ((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"US-ASCII\") NIL NIL \"7BIT\" 1152 23)(\"TEXT\" \"PLAIN\" "
            + "(\"CHARSET\" \"US-ASCII\" \"NAME\" \"cc.diff\") \"<960723163407.20117h@cac.washington.edu>\" \"Compiler diff\" \"BASE64\" 4554 73) \"MIXED\"))\r\n"
        let structure = try #require(imap(parts).first?.fetch?.structure)
        #expect(structure.type == "multipart/mixed" && structure.parts.count == 2)
        #expect(structure.parts[1].parameters["name"] == "cc.diff" && structure.parts[1].description == "Compiler diff" && structure.parts[1].encoding == "base64")
    }

    @Test("IMAP literals, in both directions and byte by byte")
    func imapLiterals() throws {
        let turns: [(Bool, String)] = [
            (true, "* OK [CAPABILITY IMAP4rev2 AUTH=PLAIN] hi\r\n"), (false, "a LOGIN {5}\r\n"), (true, "+ go\r\n"), (false, "alice {6+}\r\nse)\r\nt\r\n"),
            (true, "a OK [READ-WRITE] in\r\n"), (false, "b APPEND x {9}\r\n"), (true, "b NO [OVERQUOTA] full\r\n"),
            (false, "c UID FETCH 1 (BODY[HEADER.FIELDS (FROM)] BINARY[1])\r\n"),
            (true, "* 1 FETCH (UID 7 BODY[HEADER.FIELDS (FROM)]<3> {4}\r\n)\r\n( BINARY[1] ~{2}\r\n\0\0 FLAGS (\\Seen $A))\r\nc OK\r\n"),
            (false, "d IDLE\r\n"), (true, "+ \r\n* 5 EXISTS\r\n"), (false, "DONE\r\n"), (true, "d OK done\r\n"),
            (false, "e AUTHENTICATE PLAIN\r\n"), (true, "+ \r\n"), (false, "AGEAYg==\r\n"), (true, "e NO bad\r\n"),
        ]
        var (whole, bytewise) = (IMAPConnection(), IMAPConnection())
        let events = turns.flatMap { whole.receive(Data($0.1.utf8), fromServer: $0.0) }
        #expect(turns.flatMap { turn in Data(turn.1.utf8).flatMap { bytewise.receive(Data([$0]), fromServer: turn.0) } } == events)
        let commands = events.compactMap { if case .command(let command) = $0 { return command } else { return IMAPCommand?.none } }
        #expect(commands.map(\.name) == ["LOGIN", "FETCH", "IDLE", "AUTHENTICATE"])
        #expect(commands[0].arguments.map(\.text) == ["alice", "se)\r\nt"] && commands[0].literals.map(\.isSynchronizing) == [true, false])
        #expect(commands[1].isUID && commands[1].arguments[1].items?.count == 2)
        let responses = events.compactMap { if case .response(let response) = $0 { return response } else { return IMAPResponse?.none } }
        #expect(responses[0].capabilities == ["IMAP4REV2", "AUTH=PLAIN"])
        #expect(responses[2].status?.code?.name == "OVERQUOTA")
        let fetch = try #require(responses.compactMap(\.fetch).first)
        #expect(fetch.uid == 7 && fetch.flags == ["\\Seen", "$A"])
        #expect(fetch.sections.map(\.specifier) == ["HEADER.FIELDS (FROM)", "1"] && fetch.sections[0].origin == 3)
        #expect(fetch.sections[0].content == Data(")\r\n(".utf8) && fetch.sections[1].content == Data([0, 0]) && fetch.sections[1].isDecoded)
        #expect(events.contains(.idleEnded))
        guard case .login(let login, false)? = events.last else { Issue.record("no login"); return }
        #expect(login.username == "a" && login.password == "b" && !login.hasInitialResponse)
    }

    @Test("IMAP lists, searches and states of mailboxes")
    func imapData() throws {
        let responses = imap("""
            * LIST (\\HasNoChildren \\Sent) "/" "Sent \\"x\\""
            * STATUS blurdybloop (MESSAGES 231 UIDNEXT 44292)
            * ESEARCH (TAG "A285") UID MIN 7 MAX 3800
            * SEARCH 2 84 882
            * ENABLED CONDSTORE

            """)
        try #require(responses.count == 5)
        let mailbox = try #require(responses[0].mailbox)
        #expect(mailbox.attributes == ["\\HasNoChildren", "\\Sent"] && mailbox.delimiter == "/" && mailbox.name == "Sent \"x\"")
        #expect(responses[1].mailboxStatus?.values == ["MESSAGES": 231, "UIDNEXT": 44292])
        #expect(responses[2].searchResult?["MAX"]?.number == 3800)
        #expect(responses[3].matches == [2, 84, 882] && responses[4].enabled == ["CONDSTORE"])
    }

    @Test("delivery reports of RFC 3464 and calendars of RFC 5545")
    func reports() throws {
        let report = MIMEEntity(Data("""
            Content-Type: message/delivery-status\r
            \r
            Reporting-MTA: dns; cs.utk.edu\r
            \r
            Original-Recipient: rfc822;louisl@larry.slip.umd.edu\r
            Status: 4.0.0\r
            Diagnostic-Code: smtp; 426 connection timed\r
             out\r

            """.utf8))
        #expect(report.reportFields.map(\.count) == [1, 3])
        #expect(MIMEEntity(Data("Content-Type: message/delivery-status\n\n no fields".utf8)).reportFields == [])
        #expect(report.reportFields.last?.last?.value == "smtp; 426 connection timed out")
        let calendar = ContentLineComponent.parse(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nATTENDEE;CN=\"A:B;C\";ROLE=CHAIR:mailto:a@x\r\nDESCRIPTION:one\r\n  two\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
        let event = try #require(calendar.first?.components.first)
        #expect(event.properties[0].parameters == ["CN": "A:B;C", "ROLE": "CHAIR"] && event["ATTENDEE"] == "mailto:a@x")
        #expect(event["DESCRIPTION"] == "one two")
    }

    @Test("base64 that arrives in pieces")
    func base64InPieces() {
        let bytes = Data((0..<1000).map { UInt8(truncatingIfNeeded: $0 * 7) })
        for length in [0, 1, 2, 3, 998, 999, 1000] {
            let plain = bytes.prefix(length)
            let text = plain.base64EncodedData(options: [.lineLength76Characters, .endLineWithCarriageReturn])
            #expect(MIMEText.base64(text) == plain)
            #expect(MIMEText.base64(Data(text.filter { $0 != 0x3D })) == plain)
            for step in [1, 3, 5, 77] {
                var decoder = MIMEText.Base64Decoder()
                var (result, rest) = (Data(), text[...])
                while !rest.isEmpty {
                    let piece = Data(rest.prefix(step))
                    result += piece.withUnsafeBytes { decoder.decode($0) }
                    rest = rest.dropFirst(step)
                }
                result += decoder.finish()
                #expect(result == plain)
            }
        }
        #expect(MIMEText.base64(Data("YQ==YmM=ZGVm".utf8)) == Data("abcdef".utf8))
        #expect(MIMEText.base64(Data("====".utf8)).isEmpty)
    }
}
