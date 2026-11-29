import Cpcap
import Testing

import SwiftPacketCapture
import SwiftPacketCore

/// `SwiftPacketCore` hard-codes the `DLT_*` numbers and libpcap's link-type
/// names so it builds without libpcap. These tests pin both copies to the
/// libpcap this module links, so the literals can never drift.
@Suite("LinkType constants match libpcap")
struct LinkTypeConstantTests {

    @Test("every named LinkType constant equals its DLT_* value")
    func constantsMatchDLT() {
        #expect(LinkType.null.rawValue == Int32(DLT_NULL))
        #expect(LinkType.ethernet.rawValue == Int32(DLT_EN10MB))
        #expect(LinkType.raw.rawValue == Int32(DLT_RAW))
        #expect(LinkType.loop.rawValue == Int32(DLT_LOOP))
        #expect(LinkType.ieee80211.rawValue == Int32(DLT_IEEE802_11))
        #expect(LinkType.ieee80211Radio.rawValue == Int32(DLT_IEEE802_11_RADIO))
        #expect(LinkType.linuxSLL.rawValue == Int32(DLT_LINUX_SLL))
        #expect(LinkType.pflog.rawValue == Int32(DLT_PFLOG))
        // Some SDKs' <pcap/dlt.h> predate DLT_LINUX_SLL2, so compare with
        // libpcap's runtime name lookup instead of the macro.
        #expect(pcap_datalink_name_to_val("LINUX_SLL2") == LinkType.linuxSLL2.rawValue)
    }

    @Test("LinkType.description agrees with pcap_datalink_val_to_name")
    func namesMatchLibpcap() {
        // Every name the core table knows must be the name libpcap gives.
        // (A newer libpcap may know names the table lacks; those print as
        // "DLT(n)" from the core, which is not a mismatch.)
        for value in Int32(0)..<Int32(70_000) {
            let description = LinkType(rawValue: value).description
            guard description != "DLT(\(value))" else { continue }
            let libpcapName = pcap_datalink_val_to_name(value).map { String(cString: $0) }
            #expect(libpcapName == description, "DLT \(value)")
        }
    }
}
