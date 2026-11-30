// The `SwiftPacket` umbrella module. It contains no packet code of its own:
// it re-exports the focused modules so `import SwiftPacket` gives exactly the
// API the single-target library used to. Depend on a focused product instead
// to pull in less:
//
// - `SwiftPacketCore`: decoding, serialization, checksums, protocols, and
//   pure-Swift pcap/pcapng file I/O. No C dependencies, no libpcap.
// - `SwiftPacketCapture`: live capture, libpcap file I/O, BPF (needs libpcap).
// - `SwiftPacketReassembly`: IP defragmentation and TCP/TLS/HTTP/SSH stream
//   reassembly.
@_exported import SwiftPacketCapture
@_exported import SwiftPacketCore
@_exported import SwiftPacketReassembly

/// Library-wide metadata and namespace.
public enum SwiftPacket {

    /// The semantic version of this Swift package.
    public static let version = "0.4.0"

    /// The version string reported by the underlying libpcap, e.g.
    /// `"libpcap version 1.10.4"`.
    ///
    /// Returns `"unknown"` if libpcap reports no version (it never should on
    /// macOS, but we handle the null pointer rather than force-unwrapping —
    /// a habit this library keeps everywhere it touches C).
    public static var libpcapVersion: String {
        libpcapLibraryVersion()
    }
}
