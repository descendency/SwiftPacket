import Cpcap
import Foundation
import SwiftPacketCore

/// Writes packets to a `.pcap` capture file.
///
/// Backed by a "dead" libpcap handle (`pcap_open_dead`) plus a dumper
/// (`pcap_dump_open`). All writes are serialized by a lock, so a writer may be
/// shared across concurrency domains; it is `@unchecked Sendable` for that
/// reason. Call ``close()`` (or let the writer deinitialize) to flush and
/// finalize the file.
public final class PcapFileWriter: @unchecked Sendable {
    private let handle: OpaquePointer
    private let dumper: OpaquePointer
    private let lock = NSLock()
    private var closed = false

    /// The link-layer type stamped into the file header.
    public let linkType: LinkType

    /// The timestamp precision of the file: ``TimestampPrecision/microsecond``
    /// writes the classic `0xA1B2C3D4` magic, ``TimestampPrecision/nanosecond``
    /// the nanosecond `0xA1B23C4D` magic.
    public let timestampPrecision: TimestampPrecision

    /// Creates a `.pcap` file at `path` for packets of the given link type.
    ///
    /// With `timestampPrecision: .nanosecond` each record keeps
    /// ``CaptureInfo/timestampNanoseconds`` exactly; with the default
    /// `.microsecond` the sub-microsecond part is truncated (as libpcap and
    /// the kernel do), so only whole-microsecond timestamps round-trip.
    /// Timestamps before 1970 are written as 0.
    /// - Throws: ``PcapError`` if the file cannot be created.
    public init(
        path: String, linkType: LinkType, snapshotLength: Int32 = 262_144,
        timestampPrecision: TimestampPrecision = .microsecond
    ) throws {
        let precisionValue =
            timestampPrecision == .nanosecond
            ? PCAP_TSTAMP_PRECISION_NANO : PCAP_TSTAMP_PRECISION_MICRO
        guard
            let handle = pcap_open_dead_with_tstamp_precision(
                linkType.rawValue, snapshotLength, UInt32(precisionValue))
        else {
            throw PcapError(kind: .other, message: "pcap_open_dead failed")
        }
        guard let dumper = path.withCString({ pcap_dump_open(handle, $0) }) else {
            let text = pcap_geterr(handle).map { String(cString: $0) } ?? "pcap_dump_open failed"
            pcap_close(handle)
            throw PcapError(kind: .io, message: text)
        }
        self.handle = handle
        self.dumper = dumper
        self.linkType = linkType
        self.timestampPrecision = timestampPrecision
    }

    deinit {
        close()
    }

    /// Appends one packet to the file.
    ///
    /// The packet's ``CaptureInfo`` supplies the record's timestamp and lengths.
    /// No-op after ``close()``.
    public func write(_ packet: CapturedPacket) {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }

        var header = pcap_pkthdr()
        // Integer split of the exact timestamp. The dumper writes the fields
        // as 32-bit values; on a nanosecond handle `tv_usec` carries
        // nanoseconds. time_t / suseconds_t: the fields' concrete types differ
        // between Darwin (Int32 microseconds) and glibc (Int); the typedefs
        // are portable, and 999_999_999 fits either.
        let nanoseconds = max(0, packet.info.timestampNanoseconds)
        let seconds = min(nanoseconds / 1_000_000_000, Int64(UInt32.max))
        let fraction = (nanoseconds % 1_000_000_000) / timestampPrecision.nanosecondsPerTick
        header.ts.tv_sec = time_t(seconds)
        header.ts.tv_usec = suseconds_t(fraction)
        // Clamp caplen to the actual bytes available so pcap_dump can never
        // read past the end of `packet.data`.
        let caplen = min(max(0, packet.info.captureLength), packet.data.count)
        let wirelen = max(caplen, packet.info.originalLength)
        header.caplen = bpf_u_int32(truncatingIfNeeded: caplen)
        header.len = bpf_u_int32(truncatingIfNeeded: wirelen)

        // pcap_dump's first argument is the dumper reinterpreted as a byte
        // pointer (its historical "user" parameter).
        let dumperUser = UnsafeMutableRawPointer(dumper).assumingMemoryBound(to: UInt8.self)
        var emptySentinel: UInt8 = 0
        if caplen == 0 {
            withUnsafePointer(to: &emptySentinel) { sentinel in
                pcap_dump(dumperUser, &header, sentinel)
            }
        } else {
            packet.data.withUnsafeBytes { raw in
                pcap_dump(dumperUser, &header, raw.bindMemory(to: UInt8.self).baseAddress!)
            }
        }
    }

    /// Flushes buffered records to disk without closing the file.
    public func flush() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        pcap_dump_flush(dumper)
    }

    /// Flushes and finalizes the file. Idempotent.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        pcap_dump_flush(dumper)
        pcap_dump_close(dumper)
        pcap_close(handle)
    }
}
