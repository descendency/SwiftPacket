import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

@Suite("SSHStreamAssembler")
struct SSHStreamAssemblerTests {
    @Test("SSHStreamAssembler handles pre-banner lines and recovers banner + KEXINIT/HASSH across segments")
    func sshStreamAssembler() async {
        let banner = Array("Welcome notice\r\nSSH-2.0-OpenSSH_9.6p1\r\n".utf8)
        // Build binary KEXINIT packet using the same helper structure.
        let kexSample = SSHKEXInitTests.sampleKEXInit()
        // Re-encode binary packet from fixture bytes.
        let lists = [
            "curve25519-sha256,ecdh-sha2-nistp256", "rsa-sha2-512,ssh-ed25519",
            "chacha20-poly1305@openssh.com,aes128-ctr", "chacha20-poly1305@openssh.com,aes128-ctr",
            "umac-64-etm@openssh.com,hmac-sha2-256", "umac-64-etm@openssh.com,hmac-sha2-256",
            "none,zlib@openssh.com", "none,zlib@openssh.com", "", "",
        ]
        var payload: [UInt8] = [20] + [UInt8](repeating: 0xAB, count: 16)
        for list in lists {
            let b = Array(list.utf8)
            payload += [UInt8(b.count >> 24), UInt8((b.count >> 16) & 0xFF), UInt8((b.count >> 8) & 0xFF), UInt8(b.count & 0xFF)] + b
        }
        payload += [0, 0, 0, 0, 0]
        let padLen = 4
        let pktLen = payload.count + padLen + 1
        let kexPacket: [UInt8] =
            [UInt8(pktLen >> 24), UInt8((pktLen >> 16) & 0xFF), UInt8((pktLen >> 8) & 0xFF), UInt8(pktLen & 0xFF), UInt8(padLen)]
            + payload + [UInt8](repeating: 0, count: padLen)

        let packets = TCPFixtures.segments(banner + kexPacket, chunk: 19, start: 1)
        let assembler = SSHStreamAssembler()
        var events: [SSHStreamEvent] = []
        for pkt in packets { events += await assembler.process(pkt) }

        #expect(events.count == 2)
        if case let .identification(ident) = events[0].discovery {
            #expect(ident.softwareVersion == "OpenSSH_9.6p1")
        } else {
            Issue.record("expected SSH identification event")
        }
        if case let .kexInit(kex) = events[1].discovery {
            #expect(kex.hassh == kexSample.hassh)
        } else {
            Issue.record("expected SSH KEXINIT event")
        }
    }

    @Test("a UTF-8 line in a segment before the banner does not end tracking")
    func utf8PreBannerLine() async {
        let bytes = Array("Willkommen in Zürich\r\nSSH-2.0-OpenSSH_9.6\r\n".utf8)
        let assembler = SSHStreamAssembler()
        var events: [SSHStreamEvent] = []
        for packet in TCPFixtures.segments(bytes, chunk: 22, start: 1) {
            events += await assembler.process(packet)
        }
        guard case .identification(let id)? = events.first?.discovery else {
            Issue.record("expected SSH identification event")
            return
        }
        #expect(id.softwareVersion == "OpenSSH_9.6")
    }
}
