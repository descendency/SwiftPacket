import Foundation
import Testing

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("SSH — banner, KEXINIT, binary packets")
struct SSHTests {
    @Test("an SSH banner parses its protocol and software versions")
    func sshBanner() {
        let banner = SSHIdentification.parse(Data("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n".utf8))
        #expect(banner?.protocolVersion == "2.0")
        #expect(banner?.softwareVersion == "OpenSSH_9.6p1")
        #expect(banner?.comments == "Ubuntu-3")
        #expect(SSHIdentification.parse(Data("HTTP/1.1 200 OK\r\n".utf8)) == nil)
    }

    @Test("an SSH KEXINIT parses all ten algorithm name-lists")
    func sshKexInit() {
        let kexInit = SSHKEXInitTests.sampleKEXInit()
        #expect(kexInit.kexAlgorithms == ["curve25519-sha256", "ecdh-sha2-nistp256"])
        #expect(kexInit.encryptionAlgorithmsClientToServer.first == "chacha20-poly1305@openssh.com")
        #expect(kexInit.compressionAlgorithmsServerToClient == ["none", "zlib@openssh.com"])
    }

    @Test("SP-13: SSHBinaryPacket messageCode framing (skipping IGNORE) and SSHKEXDHReply host-key fingerprint")
    func sshBinaryPacketAndHostKeyReply() throws {
        func wrapSSH(_ payload: Data) -> Data {
            let padLen: UInt8 = 4
            let pktLen = UInt32(1 + payload.count + Int(padLen))
            var out = Data([
                UInt8((pktLen >> 24) & 0xFF), UInt8((pktLen >> 16) & 0xFF),
                UInt8((pktLen >> 8) & 0xFF), UInt8(pktLen & 0xFF),
                padLen,
            ])
            out.append(payload)
            out.append(Data(repeating: 0, count: Int(padLen)))
            return out
        }

        let ignorePkt = wrapSSH(Data([SSHMessageCode.ignore, 0, 0, 0, 0]))
        // Build an SSH_MSG_KEXDH_REPLY (code 31) carrying an ssh-ed25519 host key blob
        let alg = Data("ssh-ed25519".utf8)
        let pub = Data(repeating: 0x42, count: 32)
        let keyBlob = Data([0, 0, 0, UInt8(alg.count)]) + alg + Data([0, 0, 0, 32]) + pub
        var replyPayload = Data([SSHMessageCode.kexDHReply, 0, 0, 0, UInt8(keyBlob.count)])
        replyPayload.append(keyBlob)
        let replyPkt = wrapSSH(replyPayload)

        let stream = ignorePkt + replyPkt
        guard case let .packet(code1, _, consumed1) = SSHBinaryPacket.parse(stream) else {
            Issue.record("Expected IGNORE packet"); return
        }
        #expect(code1 == SSHMessageCode.ignore)
        #expect(SSHMessageCode.isIgnorable(code1))

        guard case let .packet(code2, payload2, _) = SSHBinaryPacket.parse(stream.dropFirst(consumed1)) else {
            Issue.record("Expected KEXDH_REPLY packet"); return
        }
        #expect(code2 == SSHMessageCode.kexDHReply)
        let reply = try #require(SSHKEXDHReply.parsePayload(payload2))
        #expect(reply.hostKeyAlgorithm == "ssh-ed25519")
        #expect(reply.hostKeyBlob == keyBlob)
        #expect(reply.sha256Fingerprint.hasPrefix("SHA256:"))
        #expect(reply.md5Fingerprint.split(separator: ":").count == 16)
    }

    @Test("the banner is found after UTF-8 and long pre-banner lines")
    func preBannerLines() {
        let banner = "SSH-2.0-OpenSSH_9.6\r\n"
        for line in ["Willkommen in Zürich", String(repeating: "*", count: 300)] {
            let data = Data((line + "\r\n" + banner).utf8)
            let id = SSHIdentification.parse(data)
            #expect(id?.softwareVersion == "OpenSSH_9.6")
            #expect(id?.bytesConsumed == data.count)
        }
        // Binary data before it, or an identification line over 255 bytes, is not SSH.
        #expect(SSHIdentification.parse(Data([0x01, 0x0A]) + Data(banner.utf8)) == nil)
        let long = "SSH-2.0-" + String(repeating: "x", count: 246)
        #expect(SSHIdentification.parse(Data((long + "\n").utf8)) != nil)
        #expect(SSHIdentification.parse(Data((long + "x\n").utf8)) == nil)
    }
}
