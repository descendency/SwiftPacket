import Foundation
import SwiftPacketCore

/// A libpcap timestamp source (`pcap_set_tstamp_type`): which clock stamps
/// captured packets.
///
/// The named constants are libpcap's stable `PCAP_TSTAMP_*` values; any other
/// value can be passed with ``init(rawValue:)``. Devices support different
/// sets (`pcap_list_tstamp_types`); an unsupported type is a warning and
/// libpcap keeps its default.
public struct CaptureTimestampType: RawRepresentable, Sendable, Hashable {
    /// The libpcap constant.
    public let rawValue: Int32

    public init(rawValue: Int32) {
        self.rawValue = rawValue
    }

    /// Stamped by the host, characteristics unknown (`PCAP_TSTAMP_HOST`, the default).
    public static let host = CaptureTimestampType(rawValue: 0)
    /// Stamped by the host, low precision, synced with the system clock
    /// (`PCAP_TSTAMP_HOST_LOWPREC`).
    public static let hostLowPrecision = CaptureTimestampType(rawValue: 1)
    /// Stamped by the host, high precision, synced with the system clock
    /// (`PCAP_TSTAMP_HOST_HIPREC`).
    public static let hostHighPrecision = CaptureTimestampType(rawValue: 2)
    /// Stamped by the device, synced with the system clock (`PCAP_TSTAMP_ADAPTER`).
    public static let adapter = CaptureTimestampType(rawValue: 3)
    /// Stamped by the device, not synced with the system clock
    /// (`PCAP_TSTAMP_ADAPTER_UNSYNCED`).
    public static let adapterUnsynced = CaptureTimestampType(rawValue: 4)
    /// Stamped by the host, high precision, not synced with the system clock
    /// (`PCAP_TSTAMP_HOST_HIPREC_UNSYNCED`).
    public static let hostHighPrecisionUnsynced = CaptureTimestampType(rawValue: 5)
}

/// Options for opening a live capture.
///
/// Which backend reads which option:
///
/// | Option | `LiveCapture` (libpcap) | `AFPacketCapture` (Linux) |
/// |---|---|---|
/// | ``snapshotLength`` | yes | yes |
/// | ``promiscuous`` | yes | yes |
/// | ``timeoutMilliseconds`` | read timeout | poll interval and ring block timeout |
/// | ``immediate``, ``bufferSize``, ``monitorMode``, ``timestampPrecision``, ``timestampSource`` | yes | no |
/// | ``afPacket`` (ring geometry) | no | yes |
///
/// Values are checked when a capture is opened; an out-of-range value throws
/// a ``PcapError`` of kind ``PcapError/Kind/invalidConfiguration`` instead of
/// reaching the system.
public struct CaptureConfig: Sendable {
    /// Ring geometry for the Linux `AF_PACKET` `TPACKET_V3` receive ring.
    /// Read only by `AFPacketCapture`; libpcap ignores it.
    public struct AFPacketOptions: Sendable, Hashable {
        /// Bytes per ring block. Must be positive; the kernel also requires a
        /// multiple of the page size.
        public var blockSize: Int32

        /// Number of blocks in the ring. Must be positive. Total ring memory
        /// is ``blockSize`` × this.
        public var blockCount: Int32

        public init(blockSize: Int32 = 1 << 20, blockCount: Int32 = 32) {
            self.blockSize = blockSize
            self.blockCount = blockCount
        }

        /// Throws ``PcapError/Kind/invalidConfiguration`` for a non-positive
        /// block size or count.
        public func validate() throws {
            guard blockSize > 0 else {
                throw PcapError.invalidConfiguration("AF_PACKET ring blockSize must be positive (got \(blockSize))")
            }
            guard blockCount > 0 else {
                throw PcapError.invalidConfiguration("AF_PACKET ring blockCount must be positive (got \(blockCount))")
            }
        }
    }

    /// Maximum number of bytes to capture per packet (snapshot length). Must
    /// be positive. The default captures whole packets on typical links.
    public var snapshotLength: Int32

    /// Whether to place the interface into promiscuous mode.
    public var promiscuous: Bool

    /// Deliver packets as soon as they arrive instead of waiting for the
    /// kernel buffer to fill. Recommended on macOS/BSD, where the default
    /// buffering can otherwise delay delivery noticeably. libpcap only.
    public var immediate: Bool

    /// Packet-buffer timeout in milliseconds (not negative). Bounds how long
    /// a read waits before returning empty-handed, keeping cancellation
    /// responsive.
    public var timeoutMilliseconds: Int32

    /// Kernel capture-buffer size in bytes (positive), or `nil` for
    /// libpcap's default. A larger buffer tolerates longer consumer stalls
    /// before dropping (`pcap_set_buffer_size`). libpcap only.
    public var bufferSize: Int32?

    /// Whether to place the interface into 802.11 monitor (RFMON) mode, which
    /// captures raw radio frames rather than Ethernet-framed traffic
    /// (`pcap_set_rfmon`). Only meaningful on Wi-Fi interfaces that support
    /// it. libpcap only.
    public var monitorMode: Bool

    /// Desired capture timestamp precision (`pcap_set_tstamp_precision`), or
    /// `nil` to accept libpcap's default (microseconds). libpcap only.
    public var timestampPrecision: TimestampPrecision?

    /// Desired timestamp source (`pcap_set_tstamp_type`), or `nil` for the
    /// default. libpcap only.
    public var timestampSource: CaptureTimestampType?

    /// `AF_PACKET` ring geometry; ignored by libpcap.
    public var afPacket: AFPacketOptions

    /// Creates a configuration.
    public init(
        snapshotLength: Int32 = 262_144,
        promiscuous: Bool = true,
        immediate: Bool = true,
        timeoutMilliseconds: Int32 = 1000,
        bufferSize: Int32? = nil,
        monitorMode: Bool = false,
        timestampPrecision: TimestampPrecision? = nil,
        timestampSource: CaptureTimestampType? = nil,
        afPacket: AFPacketOptions = AFPacketOptions()
    ) {
        self.snapshotLength = snapshotLength
        self.promiscuous = promiscuous
        self.immediate = immediate
        self.timeoutMilliseconds = timeoutMilliseconds
        self.bufferSize = bufferSize
        self.monitorMode = monitorMode
        self.timestampPrecision = timestampPrecision
        self.timestampSource = timestampSource
        self.afPacket = afPacket
    }

    /// A sensible default: full-packet snapshot, promiscuous, immediate mode.
    public static let `default` = CaptureConfig()

    /// Throws ``PcapError/Kind/invalidConfiguration`` for a non-positive
    /// ``snapshotLength`` or ``bufferSize``, or a negative
    /// ``timeoutMilliseconds``. Called by every capture initializer; the
    /// `AF_PACKET` backend also validates ``afPacket``.
    public func validate() throws {
        guard snapshotLength > 0 else {
            throw PcapError.invalidConfiguration("snapshotLength must be positive (got \(snapshotLength))")
        }
        guard timeoutMilliseconds >= 0 else {
            throw PcapError.invalidConfiguration(
                "timeoutMilliseconds must not be negative (got \(timeoutMilliseconds))")
        }
        if let bufferSize, bufferSize <= 0 {
            throw PcapError.invalidConfiguration("bufferSize must be positive (got \(bufferSize))")
        }
    }

    // MARK: - Deprecated spellings

    /// The raw libpcap timestamp type.
    @available(*, deprecated, renamed: "timestampSource")
    public var timestampType: Int32? {
        get { timestampSource?.rawValue }
        set { timestampSource = newValue.map(CaptureTimestampType.init(rawValue:)) }
    }

    /// The per-block memory of the `AF_PACKET` ring.
    @available(*, deprecated, renamed: "afPacket.blockSize")
    public var ringBlockSize: Int32 {
        get { afPacket.blockSize }
        set { afPacket.blockSize = newValue }
    }

    /// The number of blocks in the `AF_PACKET` ring.
    @available(*, deprecated, renamed: "afPacket.blockCount")
    public var ringBlockCount: Int32 {
        get { afPacket.blockCount }
        set { afPacket.blockCount = newValue }
    }

    /// The 0.3 initializer, with a raw libpcap timestamp type and flat ring
    /// options.
    @available(*, deprecated, message: "use timestampSource: and afPacket:")
    public init(
        snapshotLength: Int32 = 262_144,
        promiscuous: Bool = true,
        immediate: Bool = true,
        timeoutMilliseconds: Int32 = 1000,
        bufferSize: Int32? = nil,
        monitorMode: Bool = false,
        timestampPrecision: TimestampPrecision? = nil,
        timestampType: Int32?,
        ringBlockSize: Int32 = 1 << 20,
        ringBlockCount: Int32 = 32
    ) {
        self.init(
            snapshotLength: snapshotLength, promiscuous: promiscuous, immediate: immediate,
            timeoutMilliseconds: timeoutMilliseconds, bufferSize: bufferSize,
            monitorMode: monitorMode, timestampPrecision: timestampPrecision,
            timestampSource: timestampType.map(CaptureTimestampType.init(rawValue:)),
            afPacket: AFPacketOptions(blockSize: ringBlockSize, blockCount: ringBlockCount))
    }

    /// The 0.3 initializer, with flat ring options.
    @available(*, deprecated, message: "use afPacket: AFPacketOptions(blockSize:blockCount:)")
    public init(
        snapshotLength: Int32 = 262_144,
        promiscuous: Bool = true,
        immediate: Bool = true,
        timeoutMilliseconds: Int32 = 1000,
        bufferSize: Int32? = nil,
        monitorMode: Bool = false,
        timestampPrecision: TimestampPrecision? = nil,
        ringBlockSize: Int32,
        ringBlockCount: Int32 = 32
    ) {
        self.init(
            snapshotLength: snapshotLength, promiscuous: promiscuous, immediate: immediate,
            timeoutMilliseconds: timeoutMilliseconds, bufferSize: bufferSize,
            monitorMode: monitorMode, timestampPrecision: timestampPrecision,
            afPacket: AFPacketOptions(blockSize: ringBlockSize, blockCount: ringBlockCount))
    }

    /// The 0.3 initializer, with flat ring options.
    @available(*, deprecated, message: "use afPacket: AFPacketOptions(blockCount:)")
    public init(
        snapshotLength: Int32 = 262_144,
        promiscuous: Bool = true,
        immediate: Bool = true,
        timeoutMilliseconds: Int32 = 1000,
        bufferSize: Int32? = nil,
        monitorMode: Bool = false,
        timestampPrecision: TimestampPrecision? = nil,
        ringBlockCount: Int32
    ) {
        self.init(
            snapshotLength: snapshotLength, promiscuous: promiscuous, immediate: immediate,
            timeoutMilliseconds: timeoutMilliseconds, bufferSize: bufferSize,
            monitorMode: monitorMode, timestampPrecision: timestampPrecision,
            afPacket: AFPacketOptions(blockCount: ringBlockCount))
    }
}

extension PcapError {
    static func invalidConfiguration(_ message: String) -> PcapError {
        PcapError(kind: .invalidConfiguration, message: message)
    }
}
