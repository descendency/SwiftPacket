import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("Sealed messages of Kerberos and NTLM")
struct KerberosCryptoTests {
    @Test("n-fold of RFC 3961")
    func fold() {
        let samples: [(String, Int, String)] = [
            ("012345", 8, "be072631276b1955"), ("password", 7, "78a07b6caf85fa"),
            ("Rough Consensus, and Running Code", 8, "bb6ed30870b7f0e0"),
            ("password", 21, "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"),
            ("MASSACHVSETTS INSTITVTE OF TECHNOLOGY", 24, "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"),
            ("Q", 21, "518a54a215a8452a518a54a215a8452a518a54a215"), ("ba", 21, "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
            ("kerberos", 16, "6b65726265726f737b9b5b2b93132b93"),
        ]
        for (text, count, wanted) in samples {
            #expect(Data(KerberosOpener.fold(Array(text.utf8), to: count)) == hexBytes(wanted), "\(text)")
        }
    }

    @Test("The samples of RFC 8009")
    func samples() throws {
        let keys: [Int32: String] = [
            19: "3705d96080c17728a0e800eab6e0d23c",
            20: "6d404d37faf79f9df0d33568d320669800eb4836472ea8a026d16b7182460c52",
        ]
        #expect(SealedFixtures.samples.count == 8)
        for sample in SealedFixtures.samples {
            let key = try #require(KerberosKey(encryptionType: sample.type, bytes: hexBytes(keys[sample.type]!)))
            #expect(key.decrypt(sample.sealed, usage: 2) == sample.plain)
            #expect(key.decrypt(sample.sealed, usage: 3) == nil)
            var broken = sample.sealed
            broken[3] ^= 1
            #expect(key.decrypt(broken, usage: 2) == nil)
            for count in 0..<sample.sealed.count { #expect(key.decrypt(sample.sealed.prefix(count), usage: 2) == nil) }
        }
    }

    @Test("Messages that impacket sealed after a Kerberos login", arguments: 0..<5)
    func kerberos(index: Int) throws {
        let login = SealedFixtures.kerberos[index]
        guard case .application(let request)? = KerberosMessage.parse(token: login.request)?.contents,
            case .applicationReply(let reply)? = KerberosMessage.parse(token: login.reply)?.contents
        else { return #expect(Bool(false)) }
        let key = try #require(KerberosKey(encryptionType: login.ticketType, bytes: login.serviceKey))
        let other = try #require(KerberosKey(encryptionType: login.ticketType, bytes: Data(login.serviceKey.reversed())))
        #expect(KerberosSecurityContext(request: request, serviceKeys: [other]) == nil)
        var context = try #require(KerberosSecurityContext(request: request, serviceKeys: [other, key]))
        #expect(context.client == "alice@EXAMPLE.TEST")
        let accepted = context.receive(reply)
        #expect(accepted)
        #expect(context.encryptionType == login.messageType)
        #expect(login.messages.count >= 3)
        for message in login.messages {
            #expect(context.unwrap(message.token) == message.plain)
            // Every byte counts, but for the lengths around the RC4 format.
            for place in stride(from: message.token.count - 1, to: 20, by: -7) {
                var broken = message.token
                broken[place] ^= 4
                #expect(context.unwrap(broken) == nil, "\(place)")
            }
            for count in 0..<min(80, message.token.count) { #expect(context.unwrap(message.token.prefix(count)) == nil) }
        }
    }

    @Test("Messages that impacket sealed or signed after an NTLM login", arguments: 0..<3)
    func ntlm(index: Int) throws {
        let login = SealedFixtures.ntlm[index]
        #expect(
            NTLMSecurityContext(
                challenge: login.challenge, authenticate: login.authenticate, passwordHashes: [Data(count: 16)]) == nil)
        var context = try #require(
            NTLMSecurityContext(
                challenge: login.challenge, authenticate: login.authenticate, passwordHashes: [Data(count: 16), login.hash]))
        #expect(context.sessionKey == login.sessionKey)
        for message in login.messages {
            let plain = context.unwrap(message.token, fromServer: message.fromServer)
            #expect(plain == message.plain)
        }
        // A repeated message does not fit.
        let first = login.messages[0]
        let again = context.unwrap(first.token, fromServer: first.fromServer)
        #expect(again == nil)
        for count in 0..<login.authenticate.count {
            _ = NTLMSecurityContext(
                challenge: login.challenge, authenticate: login.authenticate.prefix(count), passwordHashes: [login.hash])
        }
    }

    /// Written by `ktutil` of macOS.
    private static let keytab = hexBytes(
        "05020000005d0002000c4558414d504c452e5445535400046c64617000106463312e6578616d706c652e74657374000000016b38362e030012002042be5d5d53183889f7e1d428966b6180338b13aeadb1938a86284c0c97c2705600000003000000000000003b0001000c4558414d504c452e54455354000444433124000000016b38362e2c00110010e79b9868e7e5a2532bf78aafef7bef0c0000012c000000000000003a0001000c4558414d504c452e5445535400036f6c64000000016b38362e0400170010878d8014606cda29677a44efa1353fc70000000400000000")

    @Test("The file with the keys of a service")
    func keytab() throws {
        let keytab = try #require(KerberosKeytab(Self.keytab))
        #expect(keytab.entries.map(\.principal) == ["ldap/dc1.example.test@EXAMPLE.TEST", "DC1$@EXAMPLE.TEST", "old@EXAMPLE.TEST"])
        #expect(keytab.entries.map(\.keyVersion) == [3, 300, 4])
        #expect(keytab.keys.map(\.encryptionType) == [18, 17, 23])
        #expect(keytab.keys[2].bytes == hexBytes("878d8014606cda29677a44efa1353fc7"))
        #expect(KerberosKeytab(Data("no keys".utf8)) == nil)
        for count in 0..<Self.keytab.count { _ = KerberosKeytab(Self.keytab.prefix(count)) }
    }
}
