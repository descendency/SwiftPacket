/// A link-layer (data-link) type, corresponding to libpcap's `DLT_*` "linktype"
/// values. It determines which link-layer decoder a packet begins with — the
/// hand-off point to Phase 2's decoding model.
///
/// Modeled as a `RawRepresentable` wrapper rather than a closed `enum` because
/// libpcap can report data-link types we don't have named constants for; an
/// unknown value round-trips cleanly instead of failing to construct.
public struct LinkType: RawRepresentable, Hashable, Sendable {
    public let rawValue: Int32

    public init(rawValue: Int32) {
        self.rawValue = rawValue
    }
}

// The values below are the stable DLT_* numbers from libpcap's <pcap/dlt.h>
// (also the LINKTYPE_* values registered with IANA/tcpdump.org), written as
// literals so this module needs no libpcap headers. `DLT_RAW` and `DLT_LOOP`
// are the values used everywhere except OpenBSD (which this package does not
// support). SwiftPacketCaptureTests asserts each literal equals libpcap's
// constant.
extension LinkType {
    /// BSD loopback encapsulation (`DLT_NULL`).
    public static let null = LinkType(rawValue: 0)  // DLT_NULL
    /// IEEE 802.3 Ethernet (`DLT_EN10MB`).
    public static let ethernet = LinkType(rawValue: 1)  // DLT_EN10MB
    /// Raw IP with no link layer (`DLT_RAW`).
    public static let raw = LinkType(rawValue: 12)  // DLT_RAW
    /// OpenBSD loopback encapsulation (`DLT_LOOP`).
    public static let loop = LinkType(rawValue: 108)  // DLT_LOOP
    /// IEEE 802.11 wireless (`DLT_IEEE802_11`).
    public static let ieee80211 = LinkType(rawValue: 105)  // DLT_IEEE802_11
    /// IEEE 802.11 with a radiotap header (`DLT_IEEE802_11_RADIO`).
    public static let ieee80211Radio = LinkType(rawValue: 127)  // DLT_IEEE802_11_RADIO
    /// Linux "cooked" capture (`DLT_LINUX_SLL`), written by `tcpdump -i any`.
    public static let linuxSLL = LinkType(rawValue: 113)  // DLT_LINUX_SLL
    /// Linux "cooked" capture v2 (`DLT_LINUX_SLL2`, value 276), written by
    /// modern `tcpdump -i any` with 32-bit interface indices.
    public static let linuxSLL2 = LinkType(rawValue: 276)  // DLT_LINUX_SLL2
    /// BSD/macOS packet-filter logging (`DLT_PFLOG`), from `pflog0`.
    public static let pflog = LinkType(rawValue: 117)  // DLT_PFLOG
}

extension LinkType: CustomStringConvertible {
    /// The short libpcap name for this link type (e.g. `"EN10MB"`), or a
    /// `DLT(n)` placeholder when libpcap has no name for the value.
    public var description: String {
        Self.libpcapName(for: rawValue) ?? "DLT(\(rawValue))"
    }
}
