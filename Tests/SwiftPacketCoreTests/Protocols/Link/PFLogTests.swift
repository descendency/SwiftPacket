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

    @Test("the packet starts after the padding that the declared header length leaves out")
    func paddedHeader() throws {
        var header = [UInt8](repeating: 0, count: 64)
        header[0] = 61  // what pf declares for its 64-byte header
        header[1] = 2  // AF_INET
        header[60] = 2  // PF_OUT
        let inner = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1000, destinationPort: 2000), Payload(Data("abcd".utf8)),
        ])
        let frame = Data(header) + inner
        let packet = Packet.decode(frame, startingAt: .pflog, using: .standard)
        #expect(packet.summary == "PFLog | IPv4 | UDP | Payload")
        #expect(packet.layer(PFLog.self)?.direction == 2)
        #expect(try packet.serializedData() == frame)
    }

    @Test("a header cut off inside its padding still decodes")
    func headerWithoutPadding() {
        var header = [UInt8](repeating: 0, count: 61)
        header[0] = 61
        header[60] = 1
        let packet = Packet.decode(Data(header), startingAt: .pflog, using: .standard)
        #expect(packet.layer(PFLog.self)?.direction == 1)
        #expect(packet.decodeFailure == nil)
    }
}
