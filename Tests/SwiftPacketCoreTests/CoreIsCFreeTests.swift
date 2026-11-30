import Testing

import SwiftPacketCore

// SwiftPacketCore must build with no C targets and no libpcap, so that users
// who only decode bytes or read capture files in pure Swift need no system
// headers. This test target depends only on the core (plus OUI and the test
// support target, which depend only on the core), so a C module is visible
// here only if one has crept into the core's dependency graph, for example
// `Cpcap` or `CLinuxPacket` added to `SwiftPacketCore` in Package.swift.
// Building the tests (which CI does) then fails right here.
//
// The check lives in the tests rather than in the library so that a build
// system with looser module-map visibility can never break the library
// itself for downstream users.
#if canImport(Cpcap) || canImport(CLinuxPacket)
    #error("SwiftPacketCore must not depend on Cpcap or CLinuxPacket; libpcap code belongs in SwiftPacketCapture")
#endif

@Suite("SwiftPacketCore is C-free")
struct CoreIsCFreeTests {

    @Test("core decodes and reads capture files with no C module in scope")
    func coreWorksWithoutLibpcap() {
        // Compiling this file at all is the real check (see the #error above);
        // this just exercises core-only API that used to need libpcap symbols.
        #expect(LinkType.ethernet.rawValue == 1)
        #expect(LinkType.ethernet.description == "EN10MB")
        #expect(LinkType(rawValue: 65_000).description == "DLT(65000)")
    }
}
