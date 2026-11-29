import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Linux cooked capture (SLL)")
struct LinuxSLLTests: LinkFrameBuilding {
    @Test("a Linux cooked capture decodes and chains by protocol")
    func linuxSLL() {
        var sll: [UInt8] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x06]  // to-us, ethernet, addrlen 6
        sll += [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x00]  // address (8-byte field)
        sll += [0x08, 0x00]  // protocol IPv4
        let packet = Packet.decode(
            Data(sll + Self.ipStack), startingAt: .linuxSLL, using: .standard)

        #expect(packet.summary == "LinuxSLL | IPv4 | UDP | DNS")
        let layer = packet.layer(LinuxSLL.self)
        #expect(layer?.hardwareType == 1)
        #expect(layer?.address == Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]))
        #expect(layer?.protocolType == .ipv4)
    }
}
