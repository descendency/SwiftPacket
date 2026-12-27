import Foundation

/// Timestamp precision for a capture file or live capture.
public enum TimestampPrecision: Sendable, Hashable {
    case microsecond
    case nanosecond

    var ticksPerSecond: UInt64 {
        switch self {
        case .microsecond: return 1_000_000
        case .nanosecond: return 1_000_000_000
        }
    }
}

/// Errors raised while writing a capture file.
public enum CaptureFileWriteError: Error, Sendable, Equatable {
    /// Attempted a pcapng-only operation (such as adding interfaces or writing
    /// an Interface Statistics Block) on a classic `.pcap` writer.
    case unsupportedInClassicPcap
    /// Attempted to write after ``CaptureFileWriter/close()``.
    case closed
}

/// Writes a capture file — classic pcap or pcapng — with no libpcap
/// dependency.
///
/// Records are written little-endian and incrementally, so a writer streams to
/// disk without buffering the whole capture. For pcapng, additional interfaces
/// may be added with ``addInterface(linkType:snapshotLength:name:)``, per-packet
/// comments attached via ``write(_:interfaceID:comment:)``, and Interface
/// Statistics Blocks emitted via ``writeStatistics(interfaceID:received:dropped:timestamp:)``.
///
/// ```swift
/// let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
/// for packet in packets { try writer.write(packet) }
/// writer.close()
/// ```
public final class CaptureFileWriter: @unchecked Sendable {
    private let handle: FileHandle
    private let format: CaptureFileFormat
    private let precision: TimestampPrecision
    private let lock = NSLock()
    private var closed = false
    private var nextInterfaceID: UInt32 = 1

    /// The primary link type stamped into the file header (interface ID 0 for pcapng).
    public let linkType: LinkType

    /// Creates a capture file at `url`, writing its header immediately.
    /// - Throws: if the file cannot be created or the header cannot be written.
    public init(
        url: URL,
        linkType: LinkType,
        format: CaptureFileFormat = .pcap,
        snapshotLength: UInt32 = 262_144,
        timestampPrecision: TimestampPrecision = .microsecond,
        interfaceName: String? = nil
    ) throws {
        FileManager.default.createFile(atPath: url.path, contents: nil)
        self.handle = try FileHandle(forWritingTo: url)
        self.linkType = linkType
        self.format = format
        self.precision = timestampPrecision

        switch format {
        case .pcap:
            try handle.write(
                contentsOf: Self.classicHeader(
                    linkType: linkType, snapshotLength: snapshotLength, precision: precision))
        case .pcapng:
            try handle.write(contentsOf: Self.sectionHeaderBlock())
            try handle.write(
                contentsOf: Self.interfaceDescriptionBlock(
                    linkType: linkType, snapshotLength: snapshotLength, precision: precision,
                    name: interfaceName))
        }
    }

    /// Appends an additional Interface Description Block to a pcapng file and
    /// returns its assigned `interfaceID` (starting at `1`; the initial
    /// interface from `init` is `0`).
    /// - Throws: ``CaptureFileWriteError/unsupportedInClassicPcap`` for `.pcap`,
    ///   ``CaptureFileWriteError/closed`` after close, or I/O errors.
    public func addInterface(
        linkType: LinkType,
        snapshotLength: UInt32 = 262_144,
        name: String? = nil
    ) throws -> UInt32 {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        guard format == .pcapng else { throw CaptureFileWriteError.unsupportedInClassicPcap }
        let id = nextInterfaceID
        nextInterfaceID += 1
        try handle.write(
            contentsOf: Self.interfaceDescriptionBlock(
                linkType: linkType, snapshotLength: snapshotLength, precision: precision,
                name: name))
        return id
    }

    /// Appends one packet (using interface ID `0` for pcapng).
    ///
    /// In a pcapng file the packet's own ``CaptureInfo/comment`` and
    /// ``CaptureInfo/direction`` are written too, so they survive a read/write
    /// round trip; `comment`, when given, replaces the packet's. (Classic pcap
    /// has nowhere to store them.)
    /// - Throws: ``CaptureFileWriteError/closed`` after close, or I/O errors.
    public func write(
        _ packet: CapturedPacket,
        interfaceID: UInt32 = 0,
        comment: String? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        switch format {
        case .pcap:
            try handle.write(contentsOf: classicRecord(packet))
        case .pcapng:
            try handle.write(
                contentsOf: enhancedPacketBlock(
                    packet, interfaceID: interfaceID, comment: comment))
        }
    }

    /// Writes a pcapng Interface Statistics Block (ISB, block type `0x00000005`)
    /// recording received/dropped counts for `interfaceID`.
    public func writeStatistics(
        interfaceID: UInt32 = 0,
        received: UInt64,
        dropped: UInt64,
        timestamp: Date = Date()
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        guard format == .pcapng else { throw CaptureFileWriteError.unsupportedInClassicPcap }
        let totalTicks = Self.combinedTicks(
            forNanoseconds: CaptureInfo.nanoseconds(from: timestamp), precision: precision)
        var body: [UInt8] = []
        body += Self.u32(interfaceID)
        body += Self.u32(UInt32(totalTicks >> 32))
        body += Self.u32(UInt32(totalTicks & 0xFFFF_FFFF))
        // isb_ifrecv (code 4): 64-bit unsigned little-endian
        body += Self.option(code: 4, value: Self.u64(received))
        // isb_ifdrop (code 5): 64-bit unsigned little-endian
        body += Self.option(code: 5, value: Self.u64(dropped))
        body += Self.u16(0) + Self.u16(0)  // opt_endofopt
        try handle.write(contentsOf: Self.block(type: 0x0000_0005, body: body))
    }

    /// Writes a pcapng Name Resolution Block (NRB, block type `0x00000004`)
    /// recording IP-to-hostname mappings.
    public func writeNameResolution(_ records: [PcapNGNameRecord]) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        guard format == .pcapng else { throw CaptureFileWriteError.unsupportedInClassicPcap }
        try handle.write(contentsOf: Self.nameResolutionBlock(records))
    }

    /// Writes a pcapng Decryption Secrets Block (DSB, block type `0x0000000A`),
    /// such as a TLS `SSLKEYLOGFILE` or WireGuard key log.
    public func writeDecryptionSecrets(_ secrets: PcapNGDecryptionSecrets) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        guard format == .pcapng else { throw CaptureFileWriteError.unsupportedInClassicPcap }
        try handle.write(contentsOf: Self.decryptionSecretsBlock(secrets))
    }

    /// Encodes `packets` directly into an in-memory `.pcap` or `.pcapng` byte
    /// buffer without touching the filesystem.
    public static func encode(
        packets: [CapturedPacket],
        linkType: LinkType,
        format: CaptureFileFormat = .pcapng,
        snapshotLength: UInt32 = 262_144,
        timestampPrecision: TimestampPrecision = .microsecond,
        interfaceName: String? = nil,
        nameRecords: [PcapNGNameRecord] = [],
        decryptionSecrets: [PcapNGDecryptionSecrets] = []
    ) -> Data {
        var out = Data()
        switch format {
        case .pcap:
            out.append(
                classicHeader(
                    linkType: linkType, snapshotLength: snapshotLength,
                    precision: timestampPrecision))
            for packet in packets {
                out.append(classicRecord(packet, precision: timestampPrecision))
            }
        case .pcapng:
            out.append(sectionHeaderBlock())
            out.append(
                interfaceDescriptionBlock(
                    linkType: linkType, snapshotLength: snapshotLength,
                    precision: timestampPrecision, name: interfaceName))
            for secrets in decryptionSecrets {
                out.append(decryptionSecretsBlock(secrets))
            }
            if !nameRecords.isEmpty {
                out.append(nameResolutionBlock(nameRecords))
            }
            for packet in packets {
                out.append(
                    enhancedPacketBlock(
                        packet, interfaceID: 0, comment: nil, precision: timestampPrecision))
            }
        }
        return out
    }

    /// Synchronizes buffered bytes to disk without closing the file.
    public func flush() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        try handle.synchronize()
    }

    /// Finalizes the file. Idempotent.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        try? handle.close()
    }

    deinit {
        if !closed { try? handle.close() }
    }

    // MARK: - Little-endian byte helpers

    private static func u16(_ value: UInt16) -> [UInt8] {
        [UInt8(value & 0xFF), UInt8(value >> 8)]
    }

    private static func u32(_ value: UInt32) -> [UInt8] {
        [
            UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF),
            UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF),
        ]
    }

    private static func u64(_ value: UInt64) -> [UInt8] {
        (0..<8).map { UInt8((value >> ($0 * 8)) & 0xFF) }
    }

    private static func option(code: UInt16, value: [UInt8]) -> [UInt8] {
        let padding = (4 - value.count % 4) % 4
        return u16(code) + u16(UInt16(truncatingIfNeeded: value.count)) + value
            + [UInt8](repeating: 0, count: padding)
    }

    // MARK: - Classic pcap

    private static func classicHeader(
        linkType: LinkType, snapshotLength: UInt32, precision: TimestampPrecision
    ) -> Data {
        var bytes: [UInt8] = []
        let magic: UInt32 = precision == .nanosecond ? 0xA1B2_3C4D : 0xA1B2_C3D4
        bytes += u32(magic)
        bytes += u16(2) + u16(4)  // version 2.4
        bytes += u32(0)  // thiszone
        bytes += u32(0)  // sigfigs
        bytes += u32(snapshotLength)
        bytes += u32(UInt32(bitPattern: linkType.fileValue))
        return Data(bytes)
    }

    private func classicRecord(_ packet: CapturedPacket) -> Data {
        Self.classicRecord(packet, precision: precision)
    }

    private static func classicRecord(
        _ packet: CapturedPacket, precision: TimestampPrecision
    ) -> Data {
        let (seconds, subseconds) = ticks(
            forNanoseconds: packet.info.timestampNanoseconds, precision: precision)
        let caplen = packet.data.count
        let wirelen = max(caplen, packet.info.originalLength)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(16)
        bytes += u32(seconds)
        bytes += u32(subseconds)
        bytes += u32(UInt32(truncatingIfNeeded: caplen))
        bytes += u32(UInt32(truncatingIfNeeded: wirelen))
        return Data(bytes) + packet.data
    }

    // MARK: - pcapng

    private static func sectionHeaderBlock() -> Data {
        var body: [UInt8] = []
        body += u32(0x1A2B_3C4D)  // byte-order magic
        body += u16(1) + u16(0)  // version 1.0
        body += u32(0xFFFF_FFFF) + u32(0xFFFF_FFFF)  // section length: -1 (unknown)
        return block(type: 0x0A0D_0D0A, body: body)
    }

    private static func interfaceDescriptionBlock(
        linkType: LinkType, snapshotLength: UInt32, precision: TimestampPrecision,
        name: String?
    ) -> Data {
        var body: [UInt8] = []
        body += u16(UInt16(truncatingIfNeeded: linkType.fileValue))
        body += u16(0)  // reserved
        body += u32(snapshotLength)
        if let name, !name.isEmpty {
            // if_name (code 2)
            body += option(code: 2, value: Array(name.utf8))
        }
        // if_tsresol option (code 9): 6 = 1e-6, 9 = 1e-9.
        let resolution: UInt8 = precision == .nanosecond ? 9 : 6
        body += option(code: 9, value: [resolution])
        body += u16(0) + u16(0)  // opt_endofopt
        return block(type: 0x0000_0001, body: body)
    }

    private func enhancedPacketBlock(
        _ packet: CapturedPacket, interfaceID: UInt32, comment: String?
    ) -> Data {
        Self.enhancedPacketBlock(
            packet, interfaceID: interfaceID, comment: comment, precision: precision)
    }

    private static func enhancedPacketBlock(
        _ packet: CapturedPacket, interfaceID: UInt32, comment: String?,
        precision: TimestampPrecision
    ) -> Data {
        let totalTicks = combinedTicks(
            forNanoseconds: packet.info.timestampNanoseconds, precision: precision)
        let caplen = packet.data.count
        let wirelen = max(caplen, packet.info.originalLength)

        var body: [UInt8] = []
        body.reserveCapacity(24 + caplen + 16)
        body += u32(interfaceID)
        body += u32(UInt32(totalTicks >> 32))
        body += u32(UInt32(totalTicks & 0xFFFF_FFFF))
        body += u32(UInt32(truncatingIfNeeded: caplen))
        body += u32(UInt32(truncatingIfNeeded: wirelen))
        body += [UInt8](packet.data)
        let padding = (4 - caplen % 4) % 4
        body += [UInt8](repeating: 0, count: padding)

        var options: [UInt8] = []
        if let comment = comment ?? packet.info.comment, !comment.isEmpty {
            // Option lengths are 16-bit; a longer comment is cut, not wrapped.
            options += option(code: 1, value: Array(comment.utf8.prefix(65_532)))  // opt_comment
        }
        if let direction = packet.info.direction {
            // epb_flags (code 2): bits 0-1 are 1 = inbound, 2 = outbound.
            options += option(code: 2, value: u32(direction == .inbound ? 1 : 2))
        }
        if !options.isEmpty {
            body += options
            body += u16(0) + u16(0)  // opt_endofopt
        }
        return block(type: 0x0000_0006, body: body)
    }

    private static func nameResolutionBlock(_ records: [PcapNGNameRecord]) -> Data {
        var body: [UInt8] = []
        for record in records {
            let recordType: UInt16
            var value: [UInt8] = []
            switch record {
            case .ipv4(let address, let names):
                recordType = 1
                value.append(contentsOf: address.bytes)
                for name in names {
                    value.append(contentsOf: name.utf8)
                    value.append(0)
                }
            case .ipv6(let address, let names):
                recordType = 2
                value.append(contentsOf: address.bytes)
                for name in names {
                    value.append(contentsOf: name.utf8)
                    value.append(0)
                }
            }
            let padding = (4 - value.count % 4) % 4
            body += u16(recordType)
            body += u16(UInt16(truncatingIfNeeded: value.count))
            body += value
            body += [UInt8](repeating: 0, count: padding)
        }
        // nrb_record_end (type 0, length 0)
        body += u16(0) + u16(0)
        return block(type: 0x0000_0004, body: body)
    }

    private static func decryptionSecretsBlock(_ secrets: PcapNGDecryptionSecrets) -> Data {
        var body: [UInt8] = []
        body.reserveCapacity(8 + secrets.data.count + 4)
        body += u32(secrets.secretsType)
        body += u32(UInt32(truncatingIfNeeded: secrets.data.count))
        body += [UInt8](secrets.data)
        let padding = (4 - secrets.data.count % 4) % 4
        body += [UInt8](repeating: 0, count: padding)
        return block(type: 0x0000_000A, body: body)
    }

    private static func block(type: UInt32, body: [UInt8]) -> Data {
        var padded = body
        padded += [UInt8](repeating: 0, count: (4 - body.count % 4) % 4)
        let total = UInt32(12 + padded.count)
        return Data(u32(type) + u32(total) + padded + u32(total))
    }

    // MARK: - Timestamp split

    // Exact integer arithmetic from ``CaptureInfo/timestampNanoseconds``.
    // Both formats store unsigned times, so instants before 1970 are written
    // as 0. At microsecond precision the sub-microsecond remainder is
    // truncated (as libpcap does when it scales nanoseconds down), never
    // rounded up into the next second.

    /// The pcapng 64-bit tick count (`if_tsresol` 6 or 9).
    private static func combinedTicks(
        forNanoseconds nanoseconds: Int64, precision: TimestampPrecision
    ) -> UInt64 {
        UInt64(max(0, nanoseconds) / precision.nanosecondsPerTick)
    }

    /// Classic pcap whole seconds and sub-second ticks (strictly in
    /// `0 ..< ticksPerSecond`). Seconds past `UInt32.max` (year 2106) clamp.
    private static func ticks(forNanoseconds nanoseconds: Int64, precision: TimestampPrecision)
        -> (seconds: UInt32, subseconds: UInt32)
    {
        let clamped = max(0, nanoseconds)
        let seconds = clamped / CaptureInfo.nanosecondsPerSecond
        let subseconds = (clamped % CaptureInfo.nanosecondsPerSecond) / precision.nanosecondsPerTick
        guard seconds <= Int64(UInt32.max) else {
            return (UInt32.max, UInt32(precision.ticksPerSecond - 1))
        }
        return (UInt32(seconds), UInt32(subseconds))
    }
}
