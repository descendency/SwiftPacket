import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Ethernet")
struct EthernetTests {
    @Test("Ethernet header decodes and selects the next layer")
    func ethernet() throws {
        let result = try EthernetDecoder().decode(Data(ProtocolFixtures.ethernetHeader + [0x01, 0x02]))
        let layer = try #require(result.layer as? Ethernet)
        #expect(layer.destination == MACAddress([0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]))
        #expect(layer.source == MACAddress([0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]))
        #expect(layer.etherType == .ipv4)
        // Built-in decoders return a routing request; resolve it against the
        // standard tables (what the decode drivers do).
        if case let .next(type, _) = result.next.resolved() {
            #expect(type == .ipv4)
        } else {
            Issue.record("expected a next layer")
        }
    }
}
