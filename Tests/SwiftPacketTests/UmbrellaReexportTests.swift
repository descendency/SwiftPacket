import Foundation
import SwiftPacket
import Testing

// Deliberately imports only the umbrella (no `@testable`, no focused modules):
// if `import SwiftPacket` stopped re-exporting a module, this file would stop
// compiling.
@Suite("Umbrella module re-exports")
struct UmbrellaReexportTests {

    @Test("import SwiftPacket exposes core, capture, and reassembly API")
    func umbrellaExposesEveryModule() throws {
        // SwiftPacketCore
        let frame = Data(repeating: 0, count: 14)
        let packet = Packet.decode(frame, startingAt: .ethernet, using: .standard)
        #expect(packet.layer(Ethernet.self) != nil)
        #expect(LinkType.ethernet.description == "EN10MB")
        var stack = DecodedStack()
        StackDecoder().decode(frame, startingAt: .ethernet, into: &stack)
        #expect(stack.ethernet != nil)

        // SwiftPacketCapture
        let program = try BPFProgram("tcp", linkType: .ethernet)
        #expect(program.linkType == .ethernet)
        let _: PcapError.Type = PcapError.self

        // SwiftPacketReassembly
        let defragmenter = IPDefragmenter()
        _ = defragmenter

        // The umbrella's own namespace.
        #expect(!SwiftPacket.version.isEmpty)
        #expect(!SwiftPacket.libpcapVersion.isEmpty)
    }
}
