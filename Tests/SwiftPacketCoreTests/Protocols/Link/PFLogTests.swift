import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("pflog")
struct PFLogTests: LinkFrameBuilding {
    @Test("a pflog header decodes action and interface, then the IP packet")
    func pflog() {
        var header = [UInt8](repeating: 0, count: 64)
        header[0] = 64  // declared header length
        header[1] = 2  // AF_INET
        header[2] = 1  // block
        header[3] = 0
        let name = Array("en0".utf8)
        header.replaceSubrange(4..<(4 + name.count), with: name)
        header[39] = 7  // rule number (low byte of the UInt32 at offset 36)
        header[60] = 1  // direction: out

        let packet = Packet.decode(
            Data(header + Self.ipStack), startingAt: .pflog, using: .standard)

        #expect(packet.summary == "PFLog | IPv4 | UDP | DNS")
        let pflog = packet.layer(PFLog.self)
        #expect(pflog?.actionName == "block")
        #expect(pflog?.interfaceName == "en0")
        #expect(pflog?.ruleNumber == 7)
        #expect(pflog?.direction == 1)
    }
}
