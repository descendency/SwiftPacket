import Dispatch
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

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
/// disk without holding the whole capture. Once pending records reach 256 KiB,
/// the next append writes them out together to reduce system calls.
/// ``flush()`` writes them out and reports any error, and ``close()`` (or
/// releasing the writer) writes them out silently. For pcapng, additional interfaces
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
    /// Cumulative timings for successful and failed storage operations.
    public struct StorageStats: Sendable {
        public fileprivate(set) var bytes: UInt64 = 0
        public fileprivate(set) var writes = 0
        public fileprivate(set) var writeNs: UInt64 = 0
        public fileprivate(set) var syncs = 0
        public fileprivate(set) var syncNs: UInt64 = 0
        public fileprivate(set) var reservedBytes: Int64 = 0
        public fileprivate(set) var reserveNs: UInt64 = 0
    }
    private var io = StorageStats()
    public var storageStats: StorageStats { lock.withLock { io } }

    /// Best-effort allocation for a newly opened file. This never extends
    /// the logical length or appends padding. Unsupported platforms return zero.
    @discardableResult
    public func reserveStorage(bytes: Int64) throws -> Int64 {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        guard bytes > 0, io.reservedBytes == 0 else { return io.reservedBytes }
        #if canImport(Darwin)
        let start = DispatchTime.now().uptimeNanoseconds
        defer { io.reserveNs += DispatchTime.now().uptimeNanoseconds - start }
        var store = fstore_t()
        store.fst_flags = UInt32(F_ALLOCATEALL)
        store.fst_posmode = Int32(F_PEOFPOSMODE)
        store.fst_length = bytes
        if fcntl(handle.fileDescriptor, F_PREALLOCATE, &store) == 0 {
            io.reservedBytes = store.fst_bytesalloc
        }
        #endif
        return io.reservedBytes
    }

    private let handle: FileHandle
    private let format: CaptureFileFormat
    private let precision: TimestampPrecision
    private let lock = NSLock()
    private var closed = false
    private var nextInterfaceID: UInt32 = 1
    /// Encoded records not yet written to the file.
    private var pending: [UInt8] = []
    /// How many bytes of the file have been written.
    private var fileLength: UInt64 = 0
    private static let bufferSize = 256 << 10

    /// The primary link type stamped into the file header (interface ID 0 for pcapng).
    public let linkType: LinkType

    /// Creates a capture file at `url`, writing its header immediately.
    /// On Darwin, uncached requests F_NOCACHE on this file descriptor only.
    /// Other platforms reject this option before opening the file.
    /// Use exclusive to reject an existing destination instead of replacing it.
    /// - Throws: if the file cannot be created or the header cannot be written.
    public init(
        url: URL,
        linkType: LinkType,
        format: CaptureFileFormat = .pcap,
        snapshotLength: UInt32 = 262_144,
        timestampPrecision: TimestampPrecision = .microsecond,
        interfaceName: String? = nil,
        exclusive: Bool = false,
        uncached: Bool = false
    ) throws {
        #if !canImport(Darwin)
        if uncached { throw CocoaError(.featureUnsupported) }
        #endif
        if exclusive {
            #if canImport(Darwin) || canImport(Glibc)
            let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
                guard let path else { return -1 }
                return open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, mode_t(0o600))
            }
            guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
            self.handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            #else
            try Data().write(to: url, options: .withoutOverwriting)
            self.handle = try FileHandle(forWritingTo: url)
            #endif
        } else {
            _ = FileManager.default.createFile(atPath: url.path, contents: nil)
            self.handle = try FileHandle(forWritingTo: url)
        }
        #if canImport(Darwin)
        if uncached && fcntl(handle.fileDescriptor, F_NOCACHE, 1) != 0 {
            let code = errno
            try? handle.close()
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
        }
        #endif
        self.linkType = linkType
        self.format = format
        self.precision = timestampPrecision

        pending.reserveCapacity(Self.bufferSize + 4096)
        Self.appendFileHeader(
            to: &pending, format: format, linkType: linkType, snapshotLength: snapshotLength,
            precision: precision, interfaceName: interfaceName)
        try writePending()
    }

    #if canImport(Darwin) || canImport(Glibc)
    private func writeBytes(_ raw: UnsafeRawBufferPointer) -> (Int, Int32) {
        let start = DispatchTime.now().uptimeNanoseconds
        defer { io.writeNs += DispatchTime.now().uptimeNanoseconds - start }
        let fd = handle.fileDescriptor
        let total = raw.count
        var written = 0
        var writeErrno: Int32 = 0
        guard let base = raw.baseAddress else { return (0, 0) }
        while written < total {
            io.writes += 1
            #if canImport(Darwin)
            let n = Darwin.write(fd, base.advanced(by: written), total - written)
            #else
            let n = Glibc.write(fd, base.advanced(by: written), total - written)
            #endif
            if n > 0 {
                written += n
            } else if n < 0 {
                let err = errno
                if err == EINTR { continue }
                writeErrno = err
                break
            } else {
                writeErrno = EIO
                break
            }
        }
        io.bytes += UInt64(written)
        return (written, writeErrno)
    }
    #endif

    /// Writes `pending` to the file and empties it. If that fails partway,
    /// what did not reach the file stays, so a retry does not repeat bytes.
    private func writePending() throws {
        guard !pending.isEmpty else { return }
        #if canImport(Darwin) || canImport(Glibc)
        let total = pending.count
        let (written, writeErrno) = pending.withUnsafeBytes(writeBytes)
        fileLength += UInt64(written)
        if written == total {
            pending.removeAll(keepingCapacity: true)
            return
        }
        if written > 0 { pending.removeFirst(written) }
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(writeErrno))
        #else
        let start = DispatchTime.now().uptimeNanoseconds
        io.writes += 1
        defer {
            io.writeNs += DispatchTime.now().uptimeNanoseconds - start
            io.bytes = fileLength
        }
        do {
            try handle.write(contentsOf: pending)
        } catch {
            let end = (try? handle.offset()) ?? fileLength
            let written = min(Int(clamping: end - min(end, fileLength)), pending.count)
            pending.removeFirst(written)
            fileLength += UInt64(written)
            throw error
        }
        fileLength += UInt64(pending.count)
        pending.removeAll(keepingCapacity: true)
        #endif
    }

    /// Runs `encode`, which appends one record, with the lock held. The buffer
    /// is written out first when it is full: if that throws, the new record
    /// was not taken, and a writer whose disk is full does not keep growing.
    @inline(__always) private func append(pcapngOnly: Bool, _ encode: (inout [UInt8]) -> Void) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        if pcapngOnly {
            guard format == .pcapng else { throw CaptureFileWriteError.unsupportedInClassicPcap }
        }
        if pending.count >= Self.bufferSize { try writePending() }
        encode(&pending)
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
        var id: UInt32 = 0
        try append(pcapngOnly: true) { out in
            id = nextInterfaceID
            nextInterfaceID += 1
            Self.appendInterfaceDescription(
                to: &out, linkType: linkType, snapshotLength: snapshotLength,
                precision: precision, name: name)
        }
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
        try packet.data.withUnsafeBytes { bytes in
            try write(bytes, info: packet.info, interfaceID: interfaceID, comment: comment)
        }
    }

    /// Appends one borrowed packet, without making a ``CapturedPacket`` of it
    /// first; otherwise like ``write(_:interfaceID:comment:)-(CapturedPacket,_,_)``.
    /// - Throws: ``CaptureFileWriteError/closed`` after close, or I/O errors.
    public func write(
        _ packet: borrowing BorrowedPacketView,
        interfaceID: UInt32 = 0,
        comment: String? = nil
    ) throws {
        let info = packet.info
        try packet.withUnsafeBytes { bytes in
            try write(bytes, info: info, interfaceID: interfaceID, comment: comment)
        }
    }

    package var classicPrecision: TimestampPrecision? { format == .pcap ? precision : nil }

    /// Submit bounded vectors of already validated records. Each pointer
    /// stays inside its own withUnsafeBytes scope until writev returns.
    package func writeClassicGroup(_ chunks: [Data]) throws {
        guard chunks.count > 1 else {
            if let first = chunks.first { try writeClassicRecords(first) }
            return
        }
        #if canImport(Darwin) || canImport(Glibc)
        precondition(chunks.count <= 16)
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        try writePending()
        let fd = handle.fileDescriptor
        var vectors: [iovec] = []
        vectors.reserveCapacity(chunks.count)
        var code = EIO
        func submit(_ i: Int) -> Int {
            if i < chunks.count {
                return chunks[i].withUnsafeBytes { raw in
                    vectors.append(iovec(iov_base: UnsafeMutableRawPointer(mutating: raw.baseAddress),
                                         iov_len: raw.count))
                    return submit(i + 1)
                }
            }
            return vectors.withUnsafeBufferPointer { ptr in
                var n: Int
                repeat {
                    io.writes += 1
                    n = writev(fd, ptr.baseAddress!, Int32(ptr.count))
                } while n < 0 && errno == EINTR
                if n < 0 { code = errno }
                return n
            }
        }
        let start = DispatchTime.now().uptimeNanoseconds
        let n = submit(0)
        io.writeNs += DispatchTime.now().uptimeNanoseconds - start
        let written = max(n, 0)
        fileLength += UInt64(written)
        io.bytes += UInt64(written)
        if written == chunks.reduce(0, { $0 + $1.count }) { return }
        // On a short write retain only the unwritten suffix, including
        // the remainder of a partially written vector, for normal recovery.
        var skip = written
        for chunk in chunks {
            if skip >= chunk.count { skip -= chunk.count; continue }
            pending.append(contentsOf: chunk.dropFirst(skip))
            skip = 0
        }
        guard n > 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(code)) }
        try writePending()
        #else
        for chunk in chunks { try writeClassicRecords(chunk) }
        #endif
    }

    /// Only for validated contiguous records in this writer's on-disk format.
    /// Keep normal pending-buffer error recovery, including partial writes.
    package func writeClassicRecords(_ records: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { throw CaptureFileWriteError.closed }
        if pending.count >= Self.bufferSize { try writePending() }
        #if canImport(Darwin) || canImport(Glibc)
        if records.count >= Self.bufferSize {
            try writePending()
            let (written, error) = records.withUnsafeBytes(writeBytes)
            fileLength += UInt64(written)
            guard written == records.count else {
                pending.append(contentsOf: records.dropFirst(written))
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(error))
            }
            return
        }
        #endif
        records.withUnsafeBytes { pending.appendRawBytes($0) }
    }

    /// Encode directly from a worker block without retaining a Data slice.
    package func writeSlice(_ block: Data, range: Range<Int>, info: CaptureInfo) throws {
        try block.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            try write(UnsafeRawBufferPointer(rebasing: raw[range]), info: info, interfaceID: 0, comment: nil)
        }
    }

    private func write(
        _ bytes: UnsafeRawBufferPointer, info: CaptureInfo, interfaceID: UInt32, comment: String?
    ) throws {
        try append(pcapngOnly: false) { out in
            switch format {
            case .pcap:
                Self.appendClassicRecord(to: &out, bytes, info, precision: precision)
            case .pcapng:
                Self.appendEnhancedPacket(
                    to: &out, bytes, info, interfaceID: interfaceID, comment: comment, precision: precision)
            }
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
        try append(pcapngOnly: true) { out in
            let totalTicks = Self.combinedTicks(
                forNanoseconds: CaptureInfo.nanoseconds(from: timestamp), precision: precision)
            Self.appendBlock(to: &out, type: 0x0000_0005) { out in
                out.appendLittleEndian(interfaceID)
                out.appendLittleEndian(UInt32(totalTicks >> 32))
                out.appendLittleEndian(UInt32(totalTicks & 0xFFFF_FFFF))
                // isb_ifrecv (code 4) and isb_ifdrop (code 5)
                Self.appendOption(to: &out, code: 4) { $0.appendLittleEndian(received) }
                Self.appendOption(to: &out, code: 5) { $0.appendLittleEndian(dropped) }
                out.appendLittleEndian(UInt32(0))  // opt_endofopt
            }
        }
    }

    /// Writes a pcapng Name Resolution Block (NRB, block type `0x00000004`)
    /// recording IP-to-hostname mappings.
    public func writeNameResolution(_ records: [PcapNGNameRecord]) throws {
        try append(pcapngOnly: true) { Self.appendNameResolution(to: &$0, records) }
    }

    /// Writes a pcapng Decryption Secrets Block (DSB, block type `0x0000000A`),
    /// such as a TLS `SSLKEYLOGFILE` or WireGuard key log.
    public func writeDecryptionSecrets(_ secrets: PcapNGDecryptionSecrets) throws {
        try append(pcapngOnly: true) { Self.appendDecryptionSecrets(to: &$0, secrets) }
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
        var out: [UInt8] = []
        switch format {
        case .pcap: out.reserveCapacity(24)
        case .pcapng: out.reserveCapacity(packets.reduce(256) { $0 + $1.data.count + 48 })
        }
        appendFileHeader(
            to: &out, format: format, linkType: linkType, snapshotLength: snapshotLength,
            precision: timestampPrecision, interfaceName: interfaceName)
        switch format {
        case .pcap:
            // Classic records have no options or padding. Fill the final
            // Data directly instead of copying a second capture-sized array.
            let size = packets.reduce(out.count) { $0 + 16 + $1.data.count }
            var result = Data(count: size)
            result.withUnsafeMutableBytes { (raw: UnsafeMutableRawBufferPointer) in
                raw.copyBytes(from: out)
                var offset = out.count
                for packet in packets {
                    let header = classicHeader(count: packet.data.count, info: packet.info, precision: timestampPrecision)
                    withUnsafeBytes(of: header) { raw[offset..<(offset + 16)].copyBytes(from: $0) }
                    offset += 16
                    let end = offset + packet.data.count
                    packet.data.withUnsafeBytes { raw[offset..<end].copyBytes(from: $0) }
                    offset = end
                }
            }
            return result
        case .pcapng:
            for secrets in decryptionSecrets { appendDecryptionSecrets(to: &out, secrets) }
            if !nameRecords.isEmpty { appendNameResolution(to: &out, nameRecords) }
            for packet in packets {
                packet.data.withUnsafeBytes {
                    appendEnhancedPacket(
                        to: &out, $0, packet.info, interfaceID: 0, comment: nil, precision: timestampPrecision)
                }
            }
        }
        return Data(out)
    }

    /// Writes everything out and synchronizes it to disk without closing the
    /// file.
    /// - Throws: I/O errors, including those of packets written earlier. What
    ///   could not be written is kept for the next attempt.
    public func flush() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        try writePending()
        let start = DispatchTime.now().uptimeNanoseconds
        io.syncs += 1
        defer { io.syncNs += DispatchTime.now().uptimeNanoseconds - start }
        try handle.synchronize()
    }

    /// Writes everything out and closes the file. Idempotent. Errors are not
    /// reported; call ``flush()`` first to see them.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        finish()
    }

    deinit { finish() }

    private func finish() {
        guard !closed else { return }
        closed = true
        try? writePending()
        pending = []
        try? handle.close()
    }

    // MARK: - Encoding

    private static func appendFileHeader(
        to out: inout [UInt8], format: CaptureFileFormat, linkType: LinkType,
        snapshotLength: UInt32, precision: TimestampPrecision, interfaceName: String?
    ) {
        switch format {
        case .pcap:
            let magic: UInt32 = precision == .nanosecond ? 0xA1B2_3C4D : 0xA1B2_C3D4
            out.appendLittleEndian(magic)
            out.appendLittleEndian(UInt16(2))  // version 2.4
            out.appendLittleEndian(UInt16(4))
            out.appendLittleEndian(UInt32(0))  // thiszone
            out.appendLittleEndian(UInt32(0))  // sigfigs
            out.appendLittleEndian(snapshotLength)
            out.appendLittleEndian(UInt32(bitPattern: linkType.fileValue))
        case .pcapng:
            appendBlock(to: &out, type: 0x0A0D_0D0A) { out in
                out.appendLittleEndian(UInt32(0x1A2B_3C4D))  // byte-order magic
                out.appendLittleEndian(UInt16(1))  // version 1.0
                out.appendLittleEndian(UInt16(0))
                out.appendLittleEndian(UInt64.max)  // section length: -1 (unknown)
            }
            appendInterfaceDescription(
                to: &out, linkType: linkType, snapshotLength: snapshotLength,
                precision: precision, name: interfaceName)
        }
    }

    // MARK: Classic pcap

    private static func appendClassicRecord(
        to out: inout [UInt8], _ bytes: UnsafeRawBufferPointer, _ info: CaptureInfo,
        precision: TimestampPrecision
    ) {
        let header = classicHeader(count: bytes.count, info: info, precision: precision)
        withUnsafeBytes(of: header) { out.appendRawBytes($0) }
        out.appendRawBytes(bytes)
    }

    private static func classicHeader(
        count: Int, info: CaptureInfo, precision: TimestampPrecision
    ) -> (UInt32, UInt32, UInt32, UInt32) {
        let (seconds, subseconds) = ticks(forNanoseconds: info.timestampNanoseconds, precision: precision)
        return (
            seconds.littleEndian, subseconds.littleEndian,
            UInt32(truncatingIfNeeded: count).littleEndian,
            UInt32(truncatingIfNeeded: max(count, info.originalLength)).littleEndian
        )
    }

    // MARK: pcapng

    /// Appends a block: its type, its total length at both ends, and the body
    /// `appendBody` appends, padded to 32 bits.
    private static func appendBlock(
        to out: inout [UInt8], type: UInt32, _ appendBody: (inout [UInt8]) -> Void
    ) {
        let start = out.count
        out.appendLittleEndian(type)
        out.appendLittleEndian(UInt32(0))  // the length, once known
        appendBody(&out)
        out.appendPadding(since: start)
        finishBlock(in: &out, start: start)
    }

    private static func finishBlock(in out: inout [UInt8], start: Int) {
        let total = UInt32(truncatingIfNeeded: out.count - start + 4)
        out.appendLittleEndian(total)
        for index in 0..<4 { out[start + 4 + index] = UInt8(truncatingIfNeeded: total >> (8 * index)) }
    }

    /// Appends an option: its code, the length of its value, and the value
    /// `appendValue` appends, padded to 32 bits.
    private static func appendOption(
        to out: inout [UInt8], code: UInt16, _ appendValue: (inout [UInt8]) -> Void
    ) {
        out.appendLittleEndian(code)
        out.appendLittleEndian(UInt16(0))  // the length, once known
        let start = out.count
        appendValue(&out)
        let length = UInt16(truncatingIfNeeded: out.count - start)
        out[start - 2] = UInt8(truncatingIfNeeded: length)
        out[start - 1] = UInt8(truncatingIfNeeded: length >> 8)
        out.appendPadding(since: start)
    }

    /// `text` in UTF-8, cut at a character boundary if need be: option
    /// lengths are 16-bit, and one that is too long would wrap.
    private static func optionText(_ text: String) -> Substring.UTF8View {
        let limit = 65_532
        guard text.utf8.count > limit else { return text[...].utf8 }
        var end = text.utf8.index(text.utf8.startIndex, offsetBy: limit)
        while end.samePosition(in: text.unicodeScalars) == nil { end = text.utf8.index(before: end) }
        return text[..<end].utf8
    }

    private static func appendInterfaceDescription(
        to out: inout [UInt8], linkType: LinkType, snapshotLength: UInt32,
        precision: TimestampPrecision, name: String?
    ) {
        appendBlock(to: &out, type: 0x0000_0001) { out in
            out.appendLittleEndian(UInt16(truncatingIfNeeded: linkType.fileValue))
            out.appendLittleEndian(UInt16(0))  // reserved
            out.appendLittleEndian(snapshotLength)
            if let name, !name.isEmpty {
                appendOption(to: &out, code: 2) { $0.append(contentsOf: optionText(name)) }  // if_name
            }
            // if_tsresol (code 9): 6 = 1e-6, 9 = 1e-9.
            appendOption(to: &out, code: 9) { $0.append(precision == .nanosecond ? 9 : 6) }
            out.appendLittleEndian(UInt32(0))  // opt_endofopt
        }
    }

    private static func appendEnhancedPacket(
        to out: inout [UInt8], _ bytes: UnsafeRawBufferPointer, _ info: CaptureInfo, interfaceID: UInt32,
        comment: String?, precision: TimestampPrecision
    ) {
        let totalTicks = combinedTicks(
            forNanoseconds: info.timestampNanoseconds, precision: precision)
        // With no options the block length is known up front. Write the
        // fixed fields together and avoid backpatching the length.
        let start = out.count
        let comment = comment ?? info.comment
        let hasOptions = comment?.isEmpty == false || info.direction != nil
        let length = UInt32(truncatingIfNeeded: 32 + ((bytes.count + 3) & ~3))
        let header = (
            UInt32(6).littleEndian, length.littleEndian, interfaceID.littleEndian,
            UInt32(totalTicks >> 32).littleEndian, UInt32(truncatingIfNeeded: totalTicks).littleEndian,
            UInt32(truncatingIfNeeded: bytes.count).littleEndian,
            UInt32(truncatingIfNeeded: max(bytes.count, info.originalLength)).littleEndian
        )
        withUnsafeBytes(of: header) { out.appendRawBytes($0) }
        out.appendRawBytes(bytes)
        out.appendPadding(since: start)
        if hasOptions {
            if let comment, !comment.isEmpty {
                appendOption(to: &out, code: 1) { $0.append(contentsOf: optionText(comment)) }  // opt_comment
            }
            if let direction = info.direction {
                // epb_flags (code 2): bits 0-1 are 1 = inbound, 2 = outbound.
                appendOption(to: &out, code: 2) {
                    $0.appendLittleEndian(UInt32(direction == .inbound ? 1 : 2))
                }
            }
            out.appendLittleEndian(UInt32(0))  // opt_endofopt
            finishBlock(in: &out, start: start)
        } else {
            out.appendLittleEndian(length)
        }
    }

    private static func appendNameResolution(to out: inout [UInt8], _ records: [PcapNGNameRecord]) {
        appendBlock(to: &out, type: 0x0000_0004) { out in
            for record in records {
                // A record is laid out like an option, so its length is 16-bit
                // too: names that do not fit go in more records for the same
                // address. (No real name is that long by itself; one that is
                // cannot be stored.)
                let fields: (type: UInt16, address: [UInt8], names: [String])
                switch record {
                case .ipv4(let address, let names): fields = (1, Array(address.bytes), names)
                case .ipv6(let address, let names): fields = (2, Array(address.bytes), names)
                }
                let room = 65_535 - fields.address.count
                var rest = fields.names.filter { $0.utf8.count < room }[...]
                repeat {
                    appendOption(to: &out, code: fields.type) { out in
                        out.append(contentsOf: fields.address)
                        var used = 0
                        while let name = rest.first, used + name.utf8.count + 1 <= room {
                            out.append(contentsOf: name.utf8)
                            out.append(0)
                            used += name.utf8.count + 1
                            rest.removeFirst()
                        }
                    }
                } while !rest.isEmpty
            }
            out.appendLittleEndian(UInt32(0))  // nrb_record_end
        }
    }

    private static func appendDecryptionSecrets(
        to out: inout [UInt8], _ secrets: PcapNGDecryptionSecrets
    ) {
        appendBlock(to: &out, type: 0x0000_000A) { out in
            out.appendLittleEndian(secrets.secretsType)
            out.appendLittleEndian(UInt32(truncatingIfNeeded: secrets.data.count))
            out.appendBytes(of: secrets.data)
        }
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

extension [UInt8] {
    @inline(__always)
    fileprivate mutating func appendRawBytes(_ raw: UnsafeRawBufferPointer) {
        guard let base = raw.baseAddress, raw.count > 0 else { return }
        append(contentsOf: UnsafeBufferPointer(start: base.assumingMemoryBound(to: UInt8.self), count: raw.count))
    }

    @inline(__always)
    fileprivate mutating func appendLittleEndian<T: FixedWidthInteger>(_ value: T) {
        Swift.withUnsafeBytes(of: value.littleEndian) { appendRawBytes($0) }
    }

    @inline(__always)
    fileprivate mutating func appendBytes(of data: Data) {
        data.withUnsafeBytes { appendRawBytes($0) }
    }

    /// Appends zeros until the bytes from `start` on fill whole 32-bit words.
    @inline(__always)
    fileprivate mutating func appendPadding(since start: Int) {
        while (count - start) % 4 != 0 { append(0) }
    }
}
