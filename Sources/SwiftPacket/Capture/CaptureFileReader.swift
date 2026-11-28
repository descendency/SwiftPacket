import Foundation

/// Reads a capture file — classic pcap or pcapng — with no libpcap dependency.
///
/// This is the pure-Swift counterpart to ``PcapFileReader`` (which wraps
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
        guard format == .pcapng else { return [] }
        return (try? CaptureFile.readPcapNGFullMetadata(data).interfaceDescriptions) ?? []
    }

    /// All Interface Statistics Blocks (ISB) present in a pcapng file
    /// (empty for classic `.pcap`).
    public var interfaceStatistics: [PcapNGInterfaceStatistics] {
        guard format == .pcapng else { return [] }
        return (try? CaptureFile.readPcapNGFullMetadata(data).interfaceStatistics) ?? []
    }

    /// All Name Resolution Block (NRB) host records present in a pcapng file
    /// (empty for classic `.pcap`).
    public var nameRecords: [PcapNGNameRecord] {
        guard format == .pcapng else { return [] }
        return (try? CaptureFile.readPcapNGMetadata(data).nameRecords) ?? []
    }

    /// All Decryption Secrets Blocks (DSB) present in a pcapng file (such as
    /// embedded TLS key logs; empty for classic `.pcap`).
    public var decryptionSecrets: [PcapNGDecryptionSecrets] {
        guard format == .pcapng else { return [] }
        return (try? CaptureFile.readPcapNGMetadata(data).decryptionSecrets) ?? []
    }

    /// Opens the capture file at `url` using memory mapping.
    /// - Throws: ``CaptureFileError`` if the format is unrecognized or the
    ///   header is truncated.
    public convenience init(contentsOf url: URL) throws {
        try self.init(data: Data(contentsOf: url, options: .mappedIfSafe))
    }

    /// Opens an in-memory capture buffer for streaming.
    public init(data: Data) throws {
        let cursor = try CaptureFileCursor(data: data)
        self.data = data
        self.format = cursor.format
        self.engine = StreamingCaptureEngine(cursor: cursor)
    }

    public func packets() -> PacketSequence {
        PacketSequence(engine: engine)
    }
}
