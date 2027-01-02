import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Link-layer and tunnel decoders — truncation robustness")
struct LinkRobustnessTests: LinkFrameBuilding {
    @Test("truncated link headers throw cleanly, never trap")
    func robustness() {
        let starts: [LayerType] = [.vlan, .mpls, .llc, .stp, .lldp, .eapol,
                                   .gre, .vxlan, .etherIP, .erspan, .pppoe, .ppp,
                                   .linuxSLL, .pflog, .vnTag, .pbb, .fddi, .nflog]
        for start in starts {
            for length in 0...8 {
                let data = Data(repeating: 0xFF, count: length)
                let packet = Packet.decode(data, startingAt: start, using: .standard)
                _ = packet.summary  // must not trap
            }
        }
    }
}
