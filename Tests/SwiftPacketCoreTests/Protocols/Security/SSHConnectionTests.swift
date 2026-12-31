import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("SSH connections")
struct SSHConnectionTests {
    private func open(_ keyLog: String, _ parts: [(fromServer: Bool, base64: String)]) -> (SSHConnection, [SSHPacket]) {
        var connection = SSHConnection(keyLog: .parse(keyLog))
        let packets = parts.flatMap {
            connection.receive(Data(base64Encoded: $0.base64, options: .ignoreUnknownCharacters)!, fromServer: $0.fromServer)
        }
        return (connection, packets)
    }

    private func check(_ keyLog: String, _ parts: [(fromServer: Bool, base64: String)], exchanges: Int = 1) throws -> SSHAlgorithms {
        let (connection, packets) = open(keyLog, parts)
        var login = "", command = "", output = Data(), errors = Data()
        var status: UInt32?
        for packet in packets {
            switch try #require(packet.message) {
            case .authRequest(let user, "ssh-connection", .password(let password)): login = user + ":" + password
            case .channelRequest(_, _, _, .execute(let text)): command = command.isEmpty ? text : command
            case .channelRequest(_, _, _, .exitStatus(let code)): status = code
            case .channelData(_, let bytes): output += bytes
            case .channelExtendedData(_, 1, let bytes): errors += bytes
            default: break
            }
        }
        #expect(login == "alice:secret" && command == "uptime" && status == 3)
        #expect(output.starts(with: Data("out:uptime".utf8)) && errors.starts(with: Data("err".utf8)))
        #expect(!connection.isSealed(fromServer: false) && !connection.isSealed(fromServer: true))
        #expect(connection.keyExchangeCount >= exchanges && connection.isStrict)
        #expect(connection.hostKey?.hostKeyAlgorithm == "ssh-ed25519")
        #expect(connection.serverIdentification?.softwareVersion == "fixture_1.0")
        return try #require(connection.algorithms)
    }

    @Test("AES in GCM")
    func gcm() throws {
        let algorithms = try check(SSHGCMFixture.keyLog, SSHGCMFixture.parts)
        #expect(algorithms.ciphers == ["aes256-gcm@openssh.com", "aes256-gcm@openssh.com"] && algorithms.macs == ["", ""])
    }

    @Test("ChaCha20 with Poly1305")
    func chacha() throws {
        #expect(try check(SSHChaChaFixture.keyLog, SSHChaChaFixture.parts).keyExchange == "ecdh-sha2-nistp384")
    }

    @Test("AES in CTR mode with the code outside, and new keys along the way")
    func ctr() throws {
        #expect(try check(SSHCTRFixture.keyLog, SSHCTRFixture.parts, exchanges: 2).macs[0] == "hmac-sha2-256-etm@openssh.com")
    }

    @Test("AES in CTR mode with the code inside, after a group exchange")
    func ctrInside() throws {
        #expect(try check(SSHCTRMacFixture.keyLog, SSHCTRMacFixture.parts).keyExchange.contains("group-exchange"))
    }

    @Test("AES in CBC mode")
    func cbc() throws {
        #expect(try check(SSHCBCFixture.keyLog, SSHCBCFixture.parts).macs == ["hmac-sha1", "hmac-sha1"])
    }

    @Test("Without the right secret, the packets stop at the new keys")
    func noSecret() {
        let wrong = SSHGCMFixture.keyLog.dropLast(2) + "00"
        for keyLog in ["", String(wrong)] {
            let (connection, packets) = open(keyLog, SSHGCMFixture.parts)
            #expect(connection.isSealed(fromServer: true) && connection.isSealed(fromServer: false))
            #expect(packets.allSatisfy { !$0.isEncrypted } && packets.contains { if case .newKeys? = $0.message { true } else { false } })
        }
    }

    @Test("ChaCha20 and Poly1305 of RFC 8439")
    func primitives() {
        let input = hexBytes("01000000 000000090000004a00000000")
        #expect(ChaCha20.block(key: Data(0..<32), input: Array(input)).prefix(16).elementsEqual(hexBytes("10f1e7e4d13b5915500fdd1fa32071c4")))
        let key = hexBytes("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b")
        #expect(Poly1305.tag(Data("Cryptographic Forum Research Group".utf8), key: Array(key)) == Array(hexBytes("a8061dc1305136c6c22b8baf0c0127a9")))
        // The sum reaches the prime (appendix A.3, tests 7 to 9).
        let two = Array(hexBytes("02") + Data(count: 31)), one = Array(hexBytes("01") + Data(count: 31))
        #expect(Poly1305.tag(Data(repeating: 255, count: 16), key: two) == Array(hexBytes("03") + Data(count: 15)))
        let long = Data(repeating: 255, count: 16) + Data([0xF0]) + Data(repeating: 255, count: 15) + Data([0x11]) + Data(count: 15)
        #expect(Poly1305.tag(long, key: one) == Array(hexBytes("05") + Data(count: 15)))
        let exact = Data(repeating: 255, count: 16) + Data([0xFB]) + Data(repeating: 254, count: 15) + Data(repeating: 1, count: 16)
        #expect(Poly1305.tag(exact, key: one) == Array(repeating: 0, count: 16))
    }

    @Test("SFTP packets and SCP lines")
    func files() throws {
        let open = try #require(try SFTPPacket.parse(hexBytes("00000016 03 00000001 00000001 61 0000000b 00000004 000081a4 ff")))
        var attributes = SFTPPacket.Attributes()
        attributes.mode = 0o100644
        #expect(open.id == 1 && open.wireLength == 26 && open.content == .open(path: "a", [.read, .write, .create], attributes))
        #expect(try SFTPPacket.parse(hexBytes("00000005 01 00000003"))?.content == .initialize(version: 3, extensions: [:]))
        #expect(try SFTPPacket.parse(hexBytes("00000009 65 00000002 00000002"))?.content == .result(.noSuchFile, message: ""))
        #expect(try SFTPPacket.parse(hexBytes("00000012 05")) == nil)
        #expect(throws: DecodingError.self) { try SFTPPacket.parse(hexBytes("00000009 68 00000002 ffffffff")) }
        let line = try #require(try SCPMessage.parse(Data("C0644 12 my file\nrest".utf8)))
        #expect(line.message == .file(mode: 0o644, size: 12, name: "my file") && line.wireLength == 17)
        #expect(try SCPMessage.parse(Data("T5 0 6 0\n".utf8))?.message == .times(modification: 5, access: 6))
        #expect(try SCPMessage.parse(Data([0]))?.message == .ok)
        #expect(try SCPMessage.parse(Data("D0755 0 dir".utf8)) == nil)
    }
}
