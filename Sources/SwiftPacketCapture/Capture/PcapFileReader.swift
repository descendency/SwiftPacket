import Cpcap
import Foundation
import SwiftPacketCore

/// Reads packets from a `.pcap` capture file.
///
/// Unlike ``LiveCapture``, reading a savefile needs no special privileges.
/// Reads follow the ``PacketSource`` contract; ``close()`` releases the
/// libpcap handle early.
public final class PcapFileReader: ClosablePacketSource, FilterablePacketSource, Sendable {
    private let engine: PcapEngine

    public var linkType: LinkType { engine.linkType }

    /// The timestamp precision libpcap delivers for this file. Always
    /// ``TimestampPrecision/nanosecond``: the file is opened with
    /// `pcap_open_offline_with_tstamp_precision(…, PCAP_TSTAMP_PRECISION_NANO)`,
    /// so nanosecond files keep full precision and microsecond files are
    /// scaled up exactly (×1000) by libpcap.
    public var timestampPrecision: TimestampPrecision {
        engine.nanosecondTimestamps ? .nanosecond : .microsecond
    }

    /// Opens the `.pcap` (or, where libpcap supports it, `.pcapng`) file at
    /// `path`.
    ///
    /// Timestamps are read at nanosecond precision, so
    /// ``CaptureInfo/timestampNanoseconds`` is exact for both microsecond and
    /// nanosecond files. (Plain `pcap_open_offline` would truncate a
    /// nanosecond file to microseconds.)
    /// - Throws: ``PcapError`` of kind ``PcapError/Kind/fileNotFound``,
    ///   ``PcapError/Kind/fileUnreadable``, or
    ///   ``PcapError/Kind/invalidFileFormat``.
    public init(path: String) throws {
        let (opened, message) = withPcapErrorBuffer { errbuf in
            path.withCString {
                pcap_open_offline_with_tstamp_precision(
                    $0, UInt32(PCAP_TSTAMP_PRECISION_NANO), errbuf)
            }
        }
        guard let handle = opened else {
            throw PcapError.openFailure(path: path, message: message)
        }
        self.engine = PcapEngine(handle: handle, isLive: false)
    }

    /// Opens the `.pcap` file at `url` (must be a file URL).
    public convenience init(url: URL) throws {
        try self.init(path: url.path)
    }

    public func packets() -> PacketSequence {
        engine.makeSequence()
    }

    /// Reads the next packet from the file and lends a zero-copy
    /// ``BorrowedPacketView`` directly over libpcap's buffer for the duration
    /// of `body`. Returns `nil` at EOF or cancellation.
    @available(
        *, deprecated,
        message: "use forEachBorrowedPacket(maxCount:state:_:), which lends a batch per call and threads caller state"
    )
    public func withNextBorrowedPacket<R: Sendable>(
        _ body: @Sendable @escaping (borrowing BorrowedPacketView) throws -> R
    ) async throws -> R? {
        try await engine.withNextBorrowedPacket(body)
    }

    /// Installs a BPF filter so only matching packets are read from the file.
    /// Set it before iterating ``packets()``.
    /// - Throws: ``PcapError`` of kind ``PcapError/Kind/filterCompileFailed``,
    ///   ``PcapError/Kind/filterInstallFailed``, or
    ///   ``PcapError/Kind/handleClosed``.
    public func setFilter(_ expression: String) throws {
        try engine.setFilter(expression)
    }

    /// Closes the libpcap handle now instead of at deinitialization.
    /// Idempotent; reads after it report end of source.
    public func close() {
        engine.close()
    }
}

extension PcapFileReader: NativeBatchSource {
    package func dispatchBatch<S: Sendable>(
        limit: Int, state: inout S,
        _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout S) -> Void
    ) async throws -> Int {
        try await engine.dispatchBatch(limit: limit, state: &state, body)
    }
}
