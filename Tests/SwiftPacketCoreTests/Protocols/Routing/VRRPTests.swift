import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("VRRP")
struct VRRPTests: RawIPv4Building {
    @Test("VRRPv2 and v3 advertisements both decode")
    func vrrp() {
        let v2: [UInt8] = [0x21, 1, 100, 1, 0, 1, 0x00, 0x00, 192, 0, 2, 1]
        let packet2 = Self.decode(proto: 112, v2)
        #expect(packet2.summary == "IPv4 | VRRP")
        let layer2 = packet2.layer(VRRP.self)
        #expect(layer2?.version == 2)
        #expect(layer2?.virtualRouterID == 1)
        #expect(layer2?.priority == 100)
        #expect(layer2?.advertisementInterval == 1)
        #expect(layer2?.addresses.first?.description == "192.0.2.1")

        let v3: [UInt8] = [0x31, 7, 200, 1, 0x00, 0x64, 0x00, 0x00, 192, 0, 2, 9]
        let layer3 = Self.decode(proto: 112, v3).layer(VRRP.self)
        #expect(layer3?.version == 3)
        #expect(layer3?.advertisementInterval == 100)
        #expect(layer3?.addresses.first?.description == "192.0.2.9")
    }
}
