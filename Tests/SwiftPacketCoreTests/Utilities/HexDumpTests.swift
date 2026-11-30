import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Hex dump")
struct HexDumpTests {
    @Test("empty data dumps to an empty string")
    func empty() {
        #expect(Data().hexDump() == "")
    }

    @Test("a short buffer renders offset, hex columns, and ASCII gutter")
    func shortBuffer() {
        let data = Data("Hello, SwiftPacket!".utf8)
        let dump = data.hexDump()
        let lines = dump.split(separator: "\n")
        #expect(lines.count == 2)  // 19 bytes → two rows
        #expect(lines[0].hasPrefix("0000  "))
        #expect(lines[1].hasPrefix("0010  "))
        // The printable text appears in the gutter (16 bytes per row).
        #expect(dump.contains("Hello, SwiftPack"))
        #expect(lines[1].hasSuffix("et!"))
        // Non-printable bytes render as dots.
        #expect(Data([0x00, 0x1F, 0x7F, 0x41]).hexDump().hasSuffix("...A"))
    }

    @Test("packet hexDump carries a layer legend over the full bytes")
    func packetDump() {
        let packet = FlowTests.samplePacket()
        let dump = packet.hexDump()
        #expect(dump.contains("Ethernet | IPv4 | UDP | DNS  (71 bytes)"))
        #expect(dump.contains("[0x0000..<0x000e] Ethernet"))
        #expect(dump.contains("[0x000e..<0x0022] IPv4"))
        // The dump body covers every byte of the packet.
        let bodyLines = dump.split(separator: "\n").filter { $0.hasPrefix("00") && $0.contains("  ") }
        #expect(bodyLines.count >= 5)  // 71 bytes → 5 hex rows
    }
}
