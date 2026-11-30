import Cpcap

/// The version string reported by the linked libpcap (`pcap_lib_version`), or
/// `"unknown"` when libpcap reports none. Surfaced publicly as
/// `SwiftPacket.libpcapVersion` by the umbrella module.
package func libpcapLibraryVersion() -> String {
    guard let cString = pcap_lib_version() else { return "unknown" }
    return String(cString: cString)
}
