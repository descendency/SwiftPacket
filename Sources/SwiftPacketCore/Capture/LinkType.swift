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
// (capture files use a separate LINKTYPE_* numbering that differs for a few of
// them; see `init(fileValue:)` below), written as literals so this module
// needs no libpcap headers. `DLT_RAW` and `DLT_LOOP` are the values used
// everywhere except OpenBSD (which this package does not support).
// SwiftPacketCaptureTests asserts each literal equals libpcap's constant.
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
    /// An IPv4 packet with no link layer (`DLT_IPV4`).
    public static let ipv4 = LinkType(rawValue: 228)  // DLT_IPV4
    /// An IPv6 packet with no link layer (`DLT_IPV6`).
    public static let ipv6 = LinkType(rawValue: 229)  // DLT_IPV6
    /// PPP, with or without the address and control bytes (`DLT_PPP`).
    public static let ppp = LinkType(rawValue: 9)  // DLT_PPP
    /// PPP over a serial line (`DLT_PPP_SERIAL`).
    public static let pppSerial = LinkType(rawValue: 50)  // DLT_PPP_SERIAL
    /// An FDDI ring (`DLT_FDDI`).
    public static let fddi = LinkType(rawValue: 10)  // DLT_FDDI
    /// What the Linux firewall logs (`DLT_NFLOG`), as from `tcpdump -i nflog`.
    public static let nflog = LinkType(rawValue: 239)  // DLT_NFLOG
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

// MARK: - Link types in capture files

extension LinkType {
    /// The link types whose number in a capture file (`LINKTYPE_*`) differs
    /// from the `DLT_*` value libpcap reports for them at run time. DLT values
    /// this low were assigned differently by different systems, so files use a
    /// neutral number instead. Everything else is the same in both.
    private static let fileNumbers: [(dlt: Int32, file: Int32)] = {
        var numbers: [(dlt: Int32, file: Int32)] = [
            (11, 100),  // ATM_RFC1483
            (12, 101),  // RAW
            (15, 102),  // SLIP_BSDOS
            (16, 103),  // PPP_BSDOS
            (19, 106),  // ATM_CLIP
        ]
        #if canImport(Darwin)
            numbers.append((18, 246))  // PFSYNC
        #endif
        return numbers
    }()

    /// The link type for a number read from a pcap header or a pcapng
    /// interface block, translated the way libpcap does.
    init(fileValue: Int32) {
        let match = Self.fileNumbers.first { $0.file == fileValue }
        self.init(rawValue: match?.dlt ?? fileValue)
    }

    /// The number to write to a capture file for this link type.
    var fileValue: Int32 {
        Self.fileNumbers.first { $0.dlt == rawValue }?.file ?? rawValue
    }

    /// The link type in a classic pcap header's 32-bit network field. Only the
    /// low 26 bits are the link type; the rest can describe a frame check
    /// sequence.
    init(pcapNetworkField field: UInt32) {
        self.init(fileValue: Int32(field & 0x03FF_FFFF))
    }
}
