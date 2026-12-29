import Foundation

/// Reads a capture file — classic pcap or pcapng — with no libpcap dependency.
///
/// This is the pure-Swift counterpart to `PcapFileReader` in SwiftPacketCapture (which wraps
/// libpcap). Prefer it when you only read files: it needs no system library,
/// reads pcapng (which Wireshark writes by default), and reports each packet's
/// own link type — useful for pcapng captures that mix interfaces.
///
/// Files are memory-mapped (`.mappedIfSafe`) and streamed lazily one packet at
/// a time via ``packets()``, keeping memory usage O(1) even on multi-gigabyte
/// captures. A truncated tail yields the packets read so far rather than an
/// error.
///
/// ```swift
/// let reader = try CaptureFileReader(contentsOf: url)
/// for try await captured in reader.packets() {
///     let packet = captured.decoded(using: .standard)
///     print(packet.summary)
/// }
/// ```
///
/// ## The fastest read path
///
/// Reading a file needs no thread hop, so besides the common
/// ``PacketSource`` API the reader has a synchronous
/// ``forEachBorrowedPacket(maxCount:_:)`` that lends zero-copy views into the
/// mapped file to an ordinary closure. The closure can use any local mutable
/// state directly:
///
/// ```swift
/// let decoder = StackDecoder()
/// var stack = DecodedStack()
/// var engine = TCPReassembler.Engine()
/// try reader.forEachBorrowedPacket { view in
///     decoder.decode(view, into: &stack)
///     engine.process(stack, ownership: .borrowed)
/// }
/// ```
///
/// ``close()`` releases the mapping early; reads after it report end of
/// source, and the metadata properties report what had already been scanned.
public final class CaptureFileReader: ClosablePacketSource, Sendable {
    private let engine: StreamingCaptureEngine
    /// The pcapng metadata blocks, scanned once on first access (each
    /// property used to rescan the whole file every time it was read).
    private let metadata = MetadataCache()

    /// The container format detected for this file.
    public let format: CaptureFileFormat

    /// The link type reported for the source as a whole — the first
    /// interface's for pcapng. Individual packets carry their own
    /// ``CapturedPacket/linkType``.
    public var linkType: LinkType { engine.linkType }

    /// Materializes every packet in the capture into an array (convenience for
    /// small captures; prefer iterating ``packets()`` to stream large files in
    /// constant memory).
    /// Empty after ``close()``.
    public var parsedPackets: [CapturedPacket] {
        guard let data = engine.data else { return [] }
        return (try? CaptureFile.read(data)) ?? []
    }

    /// All Interface Description Blocks (IDB) present in a pcapng file,
    /// including `if_name`, `if_description`, `if_os`, and `if_tsresol`
    /// (empty for classic `.pcap`).
    public var interfaceDescriptions: [PcapNGInterfaceDescription] {
        pcapNGMetadata?.interfaceDescriptions ?? []
    }

    /// All Interface Statistics Blocks (ISB) present in a pcapng file
    /// (empty for classic `.pcap`).
    public var interfaceStatistics: [PcapNGInterfaceStatistics] {
        pcapNGMetadata?.interfaceStatistics ?? []
    }

    /// All Name Resolution Block (NRB) host records present in a pcapng file
    /// (empty for classic `.pcap`).
    public var nameRecords: [PcapNGNameRecord] {
        pcapNGMetadata?.nameRecords ?? []
    }

    /// All Decryption Secrets Blocks (DSB) present in a pcapng file (such as
    /// embedded TLS key logs; empty for classic `.pcap`).
    public var decryptionSecrets: [PcapNGDecryptionSecrets] {
        pcapNGMetadata?.decryptionSecrets ?? []
    }

    /// Every pcapng metadata block, from a single scan cached on first use;
    /// `nil` for classic pcap or if the scan fails.
    private var pcapNGMetadata: PcapNGMetadata? {
        guard format == .pcapng else { return nil }
        // Fetch the buffer first. A borrowed read's body holds the engine's
        // lock when it asks for metadata, so taking that lock inside the
        // cache's would deadlock with it.
        let data = engine.data
        return metadata.value { data.flatMap { try? CaptureFile.readPcapNGFullMetadata($0) } }
    }

    /// Opens the capture file at `url` using memory mapping.
    ///
    /// - Parameter copiesPacketData: See ``init(data:copiesPacketData:)``.
    /// - Throws: ``CaptureFileError``: ``CaptureFileError/fileNotFound(path:)``
    ///   or ``CaptureFileError/cannotOpen(path:reason:)`` if the file cannot
    ///   be read, ``CaptureFileError/unrecognizedFormat`` or
    ///   ``CaptureFileError/truncatedHeader`` if it is not a usable capture.
    public convenience init(contentsOf url: URL, copiesPacketData: Bool = true) throws {
        try self.init(
            data: CaptureFileError.mappedContents(of: url), copiesPacketData: copiesPacketData)
    }

    /// Opens an in-memory capture buffer for streaming.
    ///
    /// - Parameter copiesPacketData: With the default `true`, each packet's
    ///   ``CapturedPacket/data`` is a fresh copy whose indices start at 0.
    ///   Pass `false` to skip that per-packet allocation and copy: `data` is
    ///   then a slice sharing the capture's (memory-mapped) storage, so
    ///   **index it from `data.startIndex`, not 0**, and note that retaining
    ///   any packet keeps the whole capture buffer alive. The library's own
    ///   decoders handle slices.
    public init(data: Data, copiesPacketData: Bool = true) throws {
        let cursor = try CaptureFileCursor(data: data, copiesPacketData: copiesPacketData)
        self.format = cursor.format
        self.engine = StreamingCaptureEngine(cursor: cursor)
    }

    public func packets() -> PacketSequence {
        PacketSequence(engine: engine)
    }

    /// Synchronously lends up to `maxCount` packets (by default, the rest of
    /// the file) to `body` as zero-copy ``BorrowedPacketView``s pointing into
    /// the file's bytes, and returns how many it lent; `0` at end of file,
    /// after ``close()``, or once the reader was stopped by cancellation.
    ///
    /// `body` runs on the calling thread, synchronously, so it is neither
    /// escaping nor `@Sendable`: it may read and mutate any local state. This
    /// is the fastest way to read a capture: no hop, no lock per packet, no
    /// copy. It shares the reader's single cursor with ``packets()`` and the
    /// other read paths, and it does not check for task cancellation itself.
    ///
    /// The reader's lock is held while `body` runs, so other threads using
    /// this reader wait; calling back into the same reader from `body` is
    /// allowed. If `body` throws, the error is rethrown and the packet it was
    /// given counts as consumed.
    ///
    /// - Important: Each view (and any `Data` slice decoded from it) is valid
    ///   only until `body` returns for that packet; see ``BorrowedPacketView``.
    @discardableResult
    public func forEachBorrowedPacket(
        maxCount: Int = .max, _ body: (borrowing BorrowedPacketView) throws -> Void
    ) rethrows -> Int {
        try engine.forEachBorrowedPacketSynchronously(maxCount: maxCount, body)
    }

    /// Retain the underlying file storage, never the borrowed pointer.
    package func takeClassic(maxCount: Int, precision: TimestampPrecision,
                             _ body: (borrowing BorrowedPacketView, Int) -> Bool) -> (Data, Bool)? {
        engine.takeClassic(maxCount: maxCount, precision: precision, body)
    }

    package func lendForCopy(maxCount: Int, _ body: (borrowing BorrowedPacketView) throws -> Void) rethrows {
        _ = try engine.forEachBorrowedPacketSynchronously(maxCount: maxCount, includeBacking: false, body)
    }

    /// Releases the file mapping (or in-memory buffer). Idempotent. Reads
    /// after this report end of source; ``parsedPackets`` is empty and the
    /// pcapng metadata properties return only what was scanned before.
    public func close() {
        engine.close()
    }
}

/// A lazily computed, thread-safe, compute-once value.
private final class MetadataCache: @unchecked Sendable {
    private let lock = NSLock()
    private var computed = false
    private var stored: PcapNGMetadata?

    func value(_ compute: () -> PcapNGMetadata?) -> PcapNGMetadata? {
        lock.lock()
        defer { lock.unlock() }
        if !computed {
            stored = compute()
            computed = true
        }
        return stored
    }
}
