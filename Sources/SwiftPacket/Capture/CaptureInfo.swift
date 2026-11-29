import Cpcap
import Foundation

/// Packet direction reported by capture metadata (such as pcapng Enhanced
/// Packet Block `epb_flags`).
public enum PacketDirection: Sendable, Hashable {
    /// Packet was received by the capturing interface.
    case inbound
    /// Packet was transmitted by the capturing interface.
    case outbound
}

/// Metadata describing a single captured packet, mirroring libpcap's
/// `struct pcap_pkthdr` plus optional pcapng Enhanced Packet Block metadata.
public struct CaptureInfo: Hashable, Sendable {
    /// The time the packet was captured.
    public var timestamp: Date { Date(timeIntervalSinceReferenceDate: referenceInterval) }

    /// `timestamp` as stored by `Date` itself (seconds since 2001-01-01), so
    /// the round trip through ``timestamp`` is exact. Storing the plain
    /// `Double` rather than a `Date` gives `CaptureInfo` — and so
    /// ``CapturedPacket`` — a layout fixed at compile time: `Date` is a
    /// resilient Foundation type, which forced every copy, move, and
    /// `Optional` wrap of a packet through generic value-witness calls.
    private let referenceInterval: TimeInterval

    /// The number of bytes actually captured and present in the packet data.
    /// This is less than ``originalLength`` when a snapshot length truncated
    /// the packet.
    public let captureLength: Int

    /// The length of the packet as it appeared on the wire, before any
    /// snapshot-length truncation.
    public let originalLength: Int

    /// PcapNG interface ID (`epb.interface_id`), when read from a pcapng
    /// Enhanced Packet Block; `nil` for classic pcap or live libpcap captures.
    public let interfaceID: UInt32?

    /// Optional per-packet comment (`opt_comment`, code 1) from a pcapng
    /// Enhanced Packet Block.
    public let comment: String?

    /// Optional packet direction (`epb_flags`, code 2) from a pcapng Enhanced
    /// Packet Block.
    public let direction: PacketDirection?

    public init(
        timestamp: Date,
        captureLength: Int,
        originalLength: Int,
        interfaceID: UInt32? = nil,
        comment: String? = nil,
        direction: PacketDirection? = nil
    ) {
        self.referenceInterval = timestamp.timeIntervalSinceReferenceDate
        self.captureLength = captureLength
        self.originalLength = originalLength
        self.interfaceID = interfaceID
        self.comment = comment
        self.direction = direction
    }
}

extension CaptureInfo {
    /// Builds capture metadata from a libpcap packet header.
    init(_ header: pcap_pkthdr) {
        let seconds = Double(header.ts.tv_sec)
        let microseconds = Double(header.ts.tv_usec) / 1_000_000
        self.init(
            timestamp: Date(timeIntervalSince1970: seconds + microseconds),
            captureLength: Int(header.caplen),
            originalLength: Int(header.len)
        )
    }
}
