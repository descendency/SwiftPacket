import Foundation
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport
import Testing

@Suite("SSH stream banner screening")
struct SSHScreenTests {
    @Test("Screen matches the parser at line, window and identification limits")
    func boundaries() {
        let banner = "SSH-2.0-test\r\n"
        let exact = 4096 - banner.utf8.count - 1
        let samples = [
            "", "S", "SS", "SSH", "SSH-", "SSH-2.0-test", banner, "a" + banner,
            "pre\r" + banner, "pre\n" + banner, "SSH-invalid\n" + banner,
            "HTTP/1.1 200 OK\r\nX: SSH-2.0-test\r\n\r\n", "SSH-2.0-test\n\0\u{01}",
            String(repeating: "a\n", count: 31) + banner,
            String(repeating: "a\n", count: 32) + banner,
            String(repeating: "x", count: exact) + "\n" + banner,
            String(repeating: "x", count: exact + 1) + "\n" + banner,
            "SSH-2.0-" + String(repeating: "x", count: 246) + "\n",
            "SSH-2.0-" + String(repeating: "x", count: 247) + "\n",
        ]
        for text in samples {
            let bytes = Data(("padding" + text).utf8).dropFirst(7)
            #expect(SSHIdentification.parseStreamWindow(bytes) == SSHIdentification.parse(bytes))
        }
    }

    @Test("Every byte before a banner, including malformed UTF-8, matches the parser")
    func bytePrefixes() {
        for byte in UInt8.min...UInt8.max {
            for suffix in ["SSH-2.0-a\n", "\nSSH-2.0-b\r\n", "SSH-fake\nSSH-2.0-c\n"] {
                let data = Data([byte] + Array(suffix.utf8))
                #expect(SSHIdentification.parseStreamWindow(data) == SSHIdentification.parse(data))
            }
        }
    }

    @Test("Every split of preamble, marker and banner works on a nonstandard port")
    func splitBanner() throws {
        for ending in ["\n", "\r\n"] {
            let bytes = Array(("Zürich 🐦" + ending + "SSH-2.0-server comment" + ending).utf8)
            let expected = try #require(SSHIdentification.parse(Data(bytes)))
            for cut in 1..<bytes.count {
                let first = TCPFixtures.packet(seq: 1, flags: 0x10, payload: Array(bytes[..<cut]))
                let last = TCPFixtures.packet(seq: 1 + UInt32(cut), flags: 0x10, payload: Array(bytes[cut...]))
                var engine = StreamAssembler.Engine()
                #expect(engine.process(first).isEmpty)
                let events = engine.process(last)
                #expect(events.count == 1)
                guard case .ssh(let event)? = events.first, case .identification(let id) = event.discovery else {
                    Issue.record("Missing identification after split at \(cut)")
                    continue
                }
                #expect(id == expected)
                #expect(engine.process(last).isEmpty)
            }
        }
    }

    @Test("TLS control bytes disqualify SSH even with a subsequent banner")
    func binaryPreamble() {
        for first in UInt8(20)...23 {
            let bytes = [first] + Array("\nSSH-2.0-server\r\n".utf8)
            #expect(SSHIdentification.parse(Data(bytes)) == nil)
            let packet = TCPFixtures.packet(seq: 1, flags: 0x10, payload: bytes)
            var engine = StreamAssembler.Engine()
            #expect(engine.process(packet).isEmpty)
        }
    }
}
