import Foundation
import Testing
import SwiftPacketCore

@Suite("GTPv1")
struct GTPv1Tests {
    @Test("the next-extension field is ignored unless the E flag is set")
    func extensionFlagClear() throws {
        let inner = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1000, destinationPort: 2000), Payload(Data("abcd".utf8)),
        ])
        // Flags 0x32: only the sequence number is meaningful; 0x85 is stale.
        let header = Data([0x32, 0xFF, 0, UInt8(inner.count + 4), 0, 0, 0x12, 0x34, 0, 7, 0, 0x85])
        let packet = Packet.decode(header + inner, startingAt: .gtpv1, using: .standard)
        #expect(packet.summary == "GTPv1 | IPv4 | UDP | Payload")
    }
}
