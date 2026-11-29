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
public final class CaptureFileReader: PacketSource, Sendable {
    private let data: Data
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
    public var parsedPackets: [CapturedPacket] {
        (try? CaptureFile.read(data)) ?? []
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
        return metadata.value { try? CaptureFile.readPcapNGFullMetadata(data) }
    }

    /// Opens the capture file at `url` using memory mapping.
    ///
    /// - Parameter copiesPacketData: See ``init(data:copiesPacketData:)``.
    /// - Throws: ``CaptureFileError`` if the format is unrecognized or the
    ///   header is truncated.
    public convenience init(contentsOf url: URL, copiesPacketData: Bool = true) throws {
        try self.init(
            data: Data(contentsOf: url, options: .mappedIfSafe), copiesPacketData: copiesPacketData)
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
        self.data = data
        self.format = cursor.format
        self.engine = StreamingCaptureEngine(cursor: cursor)
    }

    public func packets() -> PacketSequence {
        PacketSequence(engine: engine)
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
