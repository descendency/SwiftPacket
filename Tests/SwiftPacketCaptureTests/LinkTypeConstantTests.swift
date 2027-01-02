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
        #expect(LinkType.ipv4.rawValue == Int32(DLT_IPV4))
        #expect(LinkType.ipv6.rawValue == Int32(DLT_IPV6))
        #expect(LinkType.ppp.rawValue == Int32(DLT_PPP))
        #expect(LinkType.pppSerial.rawValue == Int32(DLT_PPP_SERIAL))
        #expect(LinkType.fddi.rawValue == Int32(DLT_FDDI))
        #expect(LinkType.nflog.rawValue == Int32(DLT_NFLOG))
        // Some SDKs' <pcap/dlt.h> predate DLT_LINUX_SLL2, so compare with
        // libpcap's runtime name lookup instead of the macro.
        #expect(pcap_datalink_name_to_val("LINUX_SLL2") == LinkType.linuxSLL2.rawValue)
    }

    @Test("LinkType.description agrees with pcap_datalink_val_to_name")
    func namesMatchLibpcap() {
        // Wherever the linked libpcap names a value the core table also names,
        // the two names must be equal.
        //
        // Not a mismatch:
        // - libpcap knows a name the table lacks (a newer libpcap); the core
        //   prints "DLT(n)".
        // - the table names a value this platform's libpcap does not. A few
        //   link types are numbered differently on Apple platforms and in
        //   upstream libpcap (PFSYNC 18/246, PKTAP 149/258, PCAPNG 151), and
        //   the table carries both numberings.
        var compared = 0
        for value in Int32(0)..<Int32(70_000) {
            let description = LinkType(rawValue: value).description
            guard description != "DLT(\(value))" else { continue }
            guard let libpcapName = pcap_datalink_val_to_name(value).map({ String(cString: $0) })
            else { continue }
            compared += 1
            #expect(libpcapName == description, "DLT \(value)")
        }
        // Guard against the loop silently comparing nothing: libpcap 1.10
        // names about 150 values, on every platform.
        #expect(compared > 100)

        // The values numbered differently across platforms carry one name.
        #expect(LinkType(rawValue: 18).description == "PFSYNC")
        #expect(LinkType(rawValue: 246).description == "PFSYNC")
        #expect(LinkType(rawValue: 149).description == "PKTAP")
        #expect(LinkType(rawValue: 258).description == "PKTAP")
    }
}
