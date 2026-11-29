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
///
/// ## Timestamps
///
/// The capture time is stored exactly, as an integer count of nanoseconds
/// since the Unix epoch (``timestampNanoseconds``). Every reader in the
/// library (classic pcap, pcapng, libpcap, Linux `AF_PACKET`) fills it with
/// integer arithmetic, and every writer emits it the same way, so a
/// nanosecond-precision capture round-trips without loss. An `Int64` of
/// nanoseconds covers 1677-09-21 through 2262-04-11.
///
/// ``timestamp`` is a convenience view as a Foundation `Date`. A `Date` is a
/// `Double` of seconds since 2001-01-01, which near today's dates resolves only
/// to about 120 ns, so converting to `Date` is lossy; prefer
/// ``timestampNanoseconds`` for arithmetic, ordering, and re-writing.
public struct CaptureInfo: Hashable, Sendable {
    /// The time the packet was captured, in nanoseconds since
    /// 1970-01-01 00:00:00 UTC. Negative values are before 1970.
    ///
    /// This is the exact stored value; equality and hashing use it. Storing a
    /// plain integer rather than a `Date` also gives `CaptureInfo` — and so
    /// ``CapturedPacket`` — a layout fixed at compile time: `Date` is a
    /// resilient Foundation type, which forced every copy, move, and
    /// `Optional` wrap of a packet through generic value-witness calls.
    public let timestampNanoseconds: Int64

    /// The time the packet was captured, as a `Date`.
    ///
    /// Computed from ``timestampNanoseconds``. The conversion rounds to the
    /// nearest `Double` a `Date` can hold (about 120 ns apart for current
    /// dates), so it is lossy; see ``CaptureInfo/date(fromNanoseconds:)``.
    public var timestamp: Date { Self.date(fromNanoseconds: timestampNanoseconds) }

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

    /// Creates capture metadata with an exact timestamp in nanoseconds since
    /// the Unix epoch.
    public init(
        timestampNanoseconds: Int64,
        captureLength: Int,
        originalLength: Int,
        interfaceID: UInt32? = nil,
        comment: String? = nil,
        direction: PacketDirection? = nil
    ) {
        self.timestampNanoseconds = timestampNanoseconds
        self.captureLength = captureLength
        self.originalLength = originalLength
        self.interfaceID = interfaceID
        self.comment = comment
        self.direction = direction
    }

    /// Creates capture metadata from a `Date`, rounded to the nearest
    /// nanosecond with ``CaptureInfo/nanoseconds(from:)``.
    ///
    /// ``timestamp`` then returns the same `Date` for any date more than about
    /// 97 days from 2001-01-01, and the same `Date` to within a nanosecond
    /// otherwise.
    public init(
        timestamp: Date,
        captureLength: Int,
        originalLength: Int,
        interfaceID: UInt32? = nil,
        comment: String? = nil,
        direction: PacketDirection? = nil
    ) {
        self.init(
            timestampNanoseconds: Self.nanoseconds(from: timestamp),
            captureLength: captureLength,
            originalLength: originalLength,
            interfaceID: interfaceID,
            comment: comment,
            direction: direction)
    }
}

// MARK: - Date <-> nanosecond conversion

extension CaptureInfo {
    /// Nanoseconds per second.
    package static let nanosecondsPerSecond: Int64 = 1_000_000_000

    /// Seconds from the Unix epoch (1970) to `Date`'s reference date (2001).
    private static let referenceDateOffsetSeconds: Int64 = 978_307_200

    /// Converts a `Date` to nanoseconds since the Unix epoch, rounding to the
    /// nearest nanosecond (a value exactly halfway rounds up, to the later
    /// nanosecond).
    ///
    /// Dates outside the `Int64` range (before 1677-09-21 or after 2262-04-11,
    /// including `Date.distantPast` / `Date.distantFuture`) saturate to
    /// `Int64.min` / `Int64.max`; a NaN interval maps to `0`.
    ///
    /// A `Date` holds a `Double`, so ``date(fromNanoseconds:)`` of the result
    /// gives back the identical `Date` whenever the `Date`'s own resolution is
    /// coarser than a nanosecond — any date more than 2^23 s (about 97 days)
    /// from 2001-01-01. Closer to 2001 the round trip is exact to the
    /// nanosecond, not bit-for-bit.
    public static func nanoseconds(from date: Date) -> Int64 {
        // Split `Date`'s own stored value (seconds since 2001), not
        // `timeIntervalSince1970`, whose addition would round first.
        let interval = date.timeIntervalSinceReferenceDate
        if interval.isNaN { return 0 }
        // Int64 nanoseconds span about ±9.22e9 s around 1970.
        if interval >= 9.3e9 { return .max }
        if interval <= -9.3e9 { return .min }
        let wholeSeconds = interval.rounded(.down)
        // Exact: `interval - floor(interval)` is representable for these
        // magnitudes (it only drops `interval`'s high bits).
        let fraction = interval - wholeSeconds
        var seconds = Int64(wholeSeconds) + referenceDateOffsetSeconds
        var nanos = Int64((fraction * 1e9).rounded(.toNearestOrAwayFromZero))
        if nanos >= nanosecondsPerSecond {
            seconds += 1
            nanos -= nanosecondsPerSecond
        }
        let (scaled, overflow) = seconds.multipliedReportingOverflow(by: nanosecondsPerSecond)
        if overflow { return seconds < 0 ? .min : .max }
        let (total, overflow2) = scaled.addingReportingOverflow(nanos)
        if overflow2 { return .max }
        return total
    }

    /// Converts nanoseconds since the Unix epoch to the nearest `Date`.
    ///
    /// Lossy: a `Date` resolves only to about 120 ns for current dates (the
    /// spacing of `Double` values near 8e8 seconds since 2001).
    public static func date(fromNanoseconds nanoseconds: Int64) -> Date {
        // Floor division, so the sub-second part is in 0 ..< 1e9 and the
        // whole seconds convert to `Double` exactly.
        var seconds = nanoseconds / nanosecondsPerSecond
        var nanos = nanoseconds % nanosecondsPerSecond
        if nanos < 0 {
            seconds -= 1
            nanos += nanosecondsPerSecond
        }
        let interval = Double(seconds - referenceDateOffsetSeconds) + Double(nanos) / 1e9
        return Date(timeIntervalSinceReferenceDate: interval)
    }
}

extension TimestampPrecision {
    /// Nanoseconds per tick at this precision (1000 or 1).
    package var nanosecondsPerTick: Int64 {
        switch self {
        case .microsecond: return 1_000
        case .nanosecond: return 1
        }
    }
}
