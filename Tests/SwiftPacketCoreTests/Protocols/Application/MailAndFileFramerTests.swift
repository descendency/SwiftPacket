import Foundation
import Testing
@testable import SwiftPacketCore

@Suite("SMTP, FTP, IMAP, and POP3 framers")
struct MailAndFileFramerTests {
    @Test("SP-30: SMTP, FTP (PASV/EPSV), IMAP, and POP3 stateless framers")
    func mailAndFileProtocols() throws {
        // SMTP
        #expect(SMTPFramer.looksLikeSMTPGreeting(Data("220 mail.example.com ESMTP\r\n".utf8)))
        #expect(SMTPFramer.parse(Data("STARTTLS\r\n".utf8))?.isStartTLS == true)
        if case let .reply(code, multiline, text, _) = SMTPFramer.parse(Data("250-STARTTLS\r\n".utf8)) {
            #expect(code == 250 && multiline && text == "STARTTLS")
        } else { Issue.record("Expected SMTP reply") }

        // FTP PASV + EPSV
        let pasv = try #require(FTPFramer.parse(Data("227 Entering Passive Mode (192,0,2,10,195,80).\r\n".utf8)))
        let ep = try #require(pasv.passiveEndpoint)
        #expect(ep.address == IPv4Address(192, 0, 2, 10))
        #expect(ep.port == UInt16(195) * 256 + 80)

        let epsv = try #require(FTPFramer.parse(Data("229 Entering Extended Passive Mode (|||6446|)\r\n".utf8)))
        #expect(epsv.extendedPassivePort == 6446)

        // IMAP
        #expect(IMAPFramer.looksLikeIMAPGreeting(Data("* OK Dovecot ready.\r\n".utf8)))
        let imap = try #require(IMAPFramer.parse(Data("A001 STARTTLS\r\n".utf8)))
        #expect(imap.tag == "A001" && imap.isStartTLS)

        // POP3
        #expect(POP3Framer.looksLikePOP3Greeting(Data("+OK POP3 ready\r\n".utf8)))
        #expect(POP3Framer.parse(Data("STLS\r\n".utf8))?.isSTLS == true)
    }

    @Test("FTP passive endpoints need exactly six numbers, with or without parentheses")
    func ftpEndpoints() throws {
        func endpoint(_ line: String) -> String? {
            FTPFramer.parse(Data((line + "\r\n").utf8))?.passiveEndpoint.map { "\($0.address):\($0.port)" }
        }
        #expect(endpoint("227 Entering Passive Mode (192,0,2,10,195,80).") == "192.0.2.10:50000")
        #expect(endpoint("227 Entering Passive Mode 192,0,2,10,195,80.") == "192.0.2.10:50000")
        #expect(endpoint("227 =192,0,2,10,195,80") == "192.0.2.10:50000")
        #expect(endpoint("PORT 192,0,2,10,195,80") == "192.0.2.10:50000")
        #expect(endpoint("PORT 192,0,2,10,999,195,80") == nil)
        #expect(endpoint("PORT 192,0,2,10,195") == nil)
    }

    @Test("the text of an IMAP continuation is kept as sent")
    func imapContinuation() throws {
        let challenge = try #require(IMAPFramer.parse(Data("+ VXNlcm5hbWU6\r\n".utf8)))
        #expect(challenge.isContinuation)
        #expect(challenge.commandOrStatus == "")
        #expect(challenge.arguments == "VXNlcm5hbWU6")
        let text = try #require(IMAPFramer.parse(Data("+ Ready for more text\r\n".utf8)))
        #expect(text.arguments == "Ready for more text")
    }
}
