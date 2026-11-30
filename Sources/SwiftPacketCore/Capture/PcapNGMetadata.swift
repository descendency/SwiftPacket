import Foundation

/// A Name Resolution Block (NRB, block type `0x00000004`) record from a pcapng file.
public enum PcapNGNameRecord: Sendable, Hashable {
    /// IPv4 address (`nrb_record_ipv4`, type 1) with one or more hostnames.
    case ipv4(IPv4Address, names: [String])
    /// IPv6 address (`nrb_record_ipv6`, type 2) with one or more hostnames.
    case ipv6(IPv6Address, names: [String])
}

/// A Decryption Secrets Block (DSB, block type `0x0000000A`) from a pcapng file,
/// such as embedded TLS `SSLKEYLOGFILE` secrets or WireGuard keys.
public struct PcapNGDecryptionSecrets: Sendable, Hashable {
    /// TLS Key Log (`"TLSK"`, `0x544C534B`).
    public static let tlsKeyLogType: UInt32 = 0x544C_534B
    /// WireGuard Key Log (`"WGKL"`, `0x57474B4C`).
    public static let wireGuardKeyLogType: UInt32 = 0x5747_4B4C

    /// Four-byte secrets type identifier (e.g. ``tlsKeyLogType``).
    public let secretsType: UInt32
    /// Raw secrets payload bytes.
    public let data: Data

    /// UTF-8 string view of ``data`` (convenient for key log formats).
    public var utf8String: String? { String(data: data, encoding: .utf8) }

    public init(secretsType: UInt32, data: Data) {
        self.secretsType = secretsType
        self.data = data
    }
}

/// An Interface Description Block (IDB, block type `0x00000001`) from a pcapng file.
public struct PcapNGInterfaceDescription: Sendable, Hashable {
    /// Zero-based interface index within its pcapng section.
    public let id: UInt32
    /// Link-layer header type (`DLT_*`).
    public let linkType: LinkType
    /// Snapshot length in bytes (`snaplen`).
    public let snapshotLength: UInt32
    /// Optional interface name (`if_name`, option 2).
    public let name: String?
    /// Optional human-readable interface description (`if_description`, option 3).
    public let description: String?
    /// Optional capturing operating system name (`if_os`, option 12).
    public let os: String?
    /// Timestamp resolution in seconds per tick (`if_tsresol`, option 9; default `1e-6`).
    public let timestampResolutionSeconds: Double

    public init(
        id: UInt32,
        linkType: LinkType,
        snapshotLength: UInt32,
        name: String? = nil,
        description: String? = nil,
        os: String? = nil,
        timestampResolutionSeconds: Double = 1e-6
    ) {
        self.id = id
        self.linkType = linkType
        self.snapshotLength = snapshotLength
        self.name = name
        self.description = description
        self.os = os
        self.timestampResolutionSeconds = timestampResolutionSeconds
    }
}

/// An Interface Statistics Block (ISB, block type `0x00000005`) from a pcapng file.
public struct PcapNGInterfaceStatistics: Sendable, Hashable {
    /// Interface ID to which these statistics apply.
    public let interfaceID: UInt32
    /// When the statistics snapshot was recorded, in nanoseconds since the
    /// Unix epoch, converted exactly from the interface's `if_tsresol` ticks
    /// (see ``CaptureInfo/timestampNanoseconds``).
    public let timestampNanoseconds: Int64
    /// When the statistics snapshot was recorded, as a (lossy) `Date`.
    public var timestamp: Date { CaptureInfo.date(fromNanoseconds: timestampNanoseconds) }
    /// Packets received by the interface (`isb_ifrecv`, option 4).
    public let received: UInt64?
    /// Packets dropped by the interface (`isb_ifdrop`, option 5).
    public let dropped: UInt64?
    /// Packets accepted by the capture filter (`isb_filteraccept`, option 6).
    public let filterAccepted: UInt64?
    /// Packets dropped by the operating system (`isb_osdrop`, option 7).
    public let osDropped: UInt64?
    /// Packets delivered to the user application (`isb_usrdeliv`, option 8).
    public let deliveredToUser: UInt64?

    public init(
        interfaceID: UInt32,
        timestampNanoseconds: Int64,
        received: UInt64? = nil,
        dropped: UInt64? = nil,
        filterAccepted: UInt64? = nil,
        osDropped: UInt64? = nil,
        deliveredToUser: UInt64? = nil
    ) {
        self.interfaceID = interfaceID
        self.timestampNanoseconds = timestampNanoseconds
        self.received = received
        self.dropped = dropped
        self.filterAccepted = filterAccepted
        self.osDropped = osDropped
        self.deliveredToUser = deliveredToUser
    }

    /// Creates statistics with a `Date` timestamp, rounded to the nearest
    /// nanosecond (``CaptureInfo/nanoseconds(from:)``).
    public init(
        interfaceID: UInt32,
        timestamp: Date,
        received: UInt64? = nil,
        dropped: UInt64? = nil,
        filterAccepted: UInt64? = nil,
        osDropped: UInt64? = nil,
        deliveredToUser: UInt64? = nil
    ) {
        self.init(
            interfaceID: interfaceID,
            timestampNanoseconds: CaptureInfo.nanoseconds(from: timestamp),
            received: received, dropped: dropped, filterAccepted: filterAccepted,
            osDropped: osDropped, deliveredToUser: deliveredToUser)
    }
}

/// Complete non-packet metadata scanned from a pcapng capture file.
public struct PcapNGMetadata: Sendable, Hashable {
    public let interfaceDescriptions: [PcapNGInterfaceDescription]
    public let interfaceStatistics: [PcapNGInterfaceStatistics]
    public let nameRecords: [PcapNGNameRecord]
    public let decryptionSecrets: [PcapNGDecryptionSecrets]
}
