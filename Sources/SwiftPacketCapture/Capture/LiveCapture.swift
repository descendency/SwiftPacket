import Cpcap
import Foundation
import SwiftPacketCore

#if canImport(Darwin)
    import Darwin
#endif

/// Packet direction filter for ``LiveCapture/setDirection(_:)``.
public enum CaptureDirection: Sendable, Hashable {
    /// Capture both incoming and outgoing packets (the default).
    case inOut
    /// Capture only packets received by the host.
    case incoming
    /// Capture only packets transmitted by the host.
    case outgoing
}

/// Captures packets live from a network interface.
///
/// Live capture requires access to the BPF devices (`/dev/bpf*`), which
/// normally means running with elevated privileges or a ChmodBPF-style
/// permission grant — the same setup Wireshark uses.
///
/// Reads follow the ``PacketSource`` contract: ``packets()``,
/// ``packetBatches(maxCount:)`` and
/// ``forEachBorrowedPacket(maxCount:state:_:)`` share one cursor, and
/// cancellation or ``close()`` ends them. Borrowed batches lend views over
/// libpcap's buffer on the capture's private queue.
public final class LiveCapture: ClosablePacketSource, FilterablePacketSource,
    StatisticsReportingPacketSource, Sendable
{
    private let engine: PcapEngine

    public var linkType: LinkType { engine.linkType }

    /// The timestamp precision the activated handle actually delivers
    /// (`pcap_get_tstamp_precision`). Requesting
    /// ``CaptureConfig/timestampPrecision`` `= .nanosecond` is best effort:
    /// a device that cannot supply nanoseconds stays at microseconds. Either
    /// way ``CaptureInfo/timestampNanoseconds`` is exact for what the device
    /// delivered.
    public var timestampPrecision: TimestampPrecision {
        engine.nanosecondTimestamps ? .nanosecond : .microsecond
    }

    /// Opens a live capture on the named interface (for example `"en0"`).
    /// - Throws: ``PcapError``: ``PcapError/Kind/invalidConfiguration`` for an
    ///   out-of-range `config`, otherwise the kind libpcap reported when
    ///   activating (``PcapError/Kind/permissionDenied``,
    ///   ``PcapError/Kind/noSuchDevice``, ``PcapError/Kind/interfaceNotUp``,
    ///   ``PcapError/Kind/monitorModeUnsupported``, …).
    public init(interface: String, config: CaptureConfig = .default) throws {
        try config.validate()
        let handle = try Self.open(interface: interface, config: config)
        self.engine = PcapEngine(handle: handle, isLive: true)
    }

    public func packets() -> PacketSequence {
        engine.makeSequence()
    }

    /// Reads the next packet and lends a zero-copy ``BorrowedPacketView``
    /// directly over libpcap's receive buffer for the duration of `body`.
    /// Returns `nil` when stopped or cancelled.
    @available(
        *, deprecated,
        message: "use forEachBorrowedPacket(maxCount:state:_:), which lends a batch per call and threads caller state"
    )
    public func withNextBorrowedPacket<R: Sendable>(
        _ body: @Sendable @escaping (borrowing BorrowedPacketView) throws -> R
    ) async throws -> R? {
        try await engine.withNextBorrowedPacket(body)
    }

    /// Installs a BPF filter (for example `"tcp port 443"`) in the kernel, so
    /// only matching packets are delivered. Set it before iterating ``packets()``.
    /// - Throws: ``PcapError`` of kind ``PcapError/Kind/filterCompileFailed``,
    ///   ``PcapError/Kind/filterInstallFailed``, or
    ///   ``PcapError/Kind/handleClosed``.
    public func setFilter(_ expression: String) throws {
        try engine.setFilter(expression)
    }

    /// Restricts capture to incoming, outgoing, or both directions
    /// (`pcap_setdirection`). Not supported on all platforms or interfaces.
    /// - Throws: ``PcapError`` if the platform or interface rejects the setting.
    public func setDirection(_ direction: CaptureDirection) throws {
        try engine.setDirection(direction)
    }

    /// Returns the link-layer header types supported by this interface
    /// (`pcap_list_datalinks`).
    /// - Throws: ``PcapError`` on failure.
    public func availableDatalinks() throws -> [LinkType] {
        try engine.availableDatalinks()
    }

    /// Switches the link-layer header type used by this capture handle
    /// (`pcap_set_datalink`), updating ``linkType`` on success.
    /// - Throws: ``PcapError`` if the interface does not support `linkType`.
    public func setDatalink(_ linkType: LinkType) throws {
        try engine.setDatalink(linkType)
    }

    /// The capture's received / dropped counters (`pcap_stats`).
    /// - Throws: ``PcapError`` (drop statistics are unavailable on some
    ///   platforms and always on savefiles).
    public func statistics() throws -> CaptureStatistics {
        try engine.statistics()
    }

    /// Injects a raw frame onto the interface (`pcap_inject`).
    ///
    /// Build the bytes yourself or serialize a packet with
    /// ``Packet/serializedData(options:)`` / ``serializeLayers(_:options:)``.
    /// - Returns: the number of bytes sent.
    /// - Throws: ``PcapError`` on failure (injection may be unsupported on some
    ///   interfaces).
    @discardableResult
    public func send(_ data: Data) throws -> Int {
        try engine.inject(data)
    }

    /// Stops capture and releases the underlying libpcap handle immediately
    /// instead of waiting for deinitialization. Idempotent.
    public func close() {
        engine.close()
    }

    private static func open(interface: String, config: CaptureConfig) throws -> OpaquePointer {
        let (created, message) = withPcapErrorBuffer { errbuf in
            interface.withCString { pcap_create($0, errbuf) }
        }
        guard let handle = created else {
            throw PcapError(kind: .other, message: message.isEmpty ? "pcap_create failed" : message)
        }

        pcap_set_snaplen(handle, config.snapshotLength)
        pcap_set_promisc(handle, config.promiscuous ? 1 : 0)
        pcap_set_timeout(handle, config.timeoutMilliseconds)
        if config.immediate {
            pcap_set_immediate_mode(handle, 1)
        }
        if let bufferSize = config.bufferSize {
            pcap_set_buffer_size(handle, bufferSize)
        }
        if config.monitorMode {
            // Best effort: fails on interfaces that can't do RFMON, in which
            // case activation below surfaces the error.
            pcap_set_rfmon(handle, 1)
        }
        if let precision = config.timestampPrecision {
            let value: Int32 =
                precision == .nanosecond ? PCAP_TSTAMP_PRECISION_NANO : PCAP_TSTAMP_PRECISION_MICRO
            pcap_set_tstamp_precision(handle, value)
        }
        if let source = config.timestampSource {
            pcap_set_tstamp_type(handle, source.rawValue)
        }

        // Darwin libpcap can report a denied BPF open as PCAP_ERROR.
        // Clear stale errno and sample it before asking libpcap for text.
        #if canImport(Darwin)
            errno = 0
            let status = pcap_activate(handle)
            let activationErrno = errno
        #else
            let status = pcap_activate(handle)
            let activationErrno: Int32 = 0
        #endif
        if status < 0 {
            let error = activationError(status: status, handle: handle, activationErrno: activationErrno)
            pcap_close(handle)
            throw error
        }
        // status > 0 is a warning (e.g. promiscuous mode unavailable); proceed.
        return handle
    }
}

/// The error for a failed `pcap_activate`. libpcap's own text is used when
/// it set one (`PCAP_ERROR`, `PCAP_ERROR_NO_SUCH_DEVICE`, and
/// `PCAP_ERROR_PERM_DENIED` usually come with detail); otherwise the status
/// string.
func activationError(status: Int32, handle: OpaquePointer, activationErrno: Int32) -> PcapError {
    let text = pcap_geterr(handle).map { String(cString: $0) } ?? ""
    let message =
        text.isEmpty ? (pcap_statustostr(status).map { String(cString: $0) } ?? "pcap_activate failed") : text
    var kind = PcapError.Kind(pcapStatus: status)
    #if canImport(Darwin)
        if status == PCAP_ERROR && (activationErrno == EPERM || activationErrno == EACCES) {
            kind = .permissionDenied
        }
    #endif
    return PcapError(kind: kind, message: message, code: status)
}

extension LiveCapture: NativeBatchSource {
    package func dispatchBatch<S: Sendable>(
        limit: Int, state: inout S,
        _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout S) -> Void
    ) async throws -> Int {
        try await engine.dispatchBatch(limit: limit, state: &state, body)
    }
}
