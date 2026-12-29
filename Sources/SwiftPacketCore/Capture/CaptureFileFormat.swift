import Foundation

/// A capture-file container format.
public enum CaptureFileFormat: Sendable, Hashable {
    /// Classic libpcap `.pcap` (a global header followed by packet records).
    case pcap
    /// PcapNG `.pcapng` (a block stream; what Wireshark writes by default).
    case pcapng
}

/// An error reading a capture file with ``CaptureFileReader`` or
/// ``CaptureFile``.
///
/// The cases separate the file-level failures a caller usually wants to
/// treat differently: the file is missing (``fileNotFound(path:)``), exists
/// but cannot be read (``cannotOpen(path:reason:)``), is not a capture at all
/// (``unrecognizedFormat``), or is a capture cut off inside its header
/// (``truncatedHeader``). A capture whose *tail* is truncated is not an
/// error: the packets before the damage are returned.
public enum CaptureFileError: Error, Sendable, Equatable {
    /// No file exists at the path.
    case fileNotFound(path: String)
    /// The file exists but could not be opened or mapped (permissions, a
    /// directory, an I/O error). `reason` is the underlying error's text.
    case cannotOpen(path: String, reason: String)
    /// The bytes are neither classic pcap nor pcapng.
    case unrecognizedFormat
    /// The file ends before a required header is complete.
    case truncatedHeader
    /// The file is structurally invalid.
    case malformed(String)

    /// Reads `url` memory-mapped, translating a failure into
    /// ``fileNotFound(path:)`` or ``cannotOpen(path:reason:)``.
    static func mappedContents(of url: URL) throws -> Data {
        do {
            return try Data(contentsOf: url, options: .mappedIfSafe)
        } catch {
            throw openFailure(url, error)
        }
    }

    static func openFailure(_ url: URL, _ error: any Error) -> CaptureFileError {
        let path = url.path
        guard FileManager.default.fileExists(atPath: path) else { return .fileNotFound(path: path) }
        return .cannotOpen(path: path, reason: String(describing: error))
    }
}

/// A little/big-endian cursor over a byte buffer, returning `nil` on underflow
/// rather than trapping. Used to parse capture-file headers, whose byte order
/// is discovered from a magic number.
struct EndianReader: Sendable {
    let data: Data
    private let base: Int
    private(set) var offset: Int
    var bigEndian: Bool

    init(_ data: Data, bigEndian: Bool) {
        self.data = data
        self.base = data.startIndex
        self.offset = 0
        self.bigEndian = bigEndian
    }

    var remaining: Int { data.count - offset }
    var isAtEnd: Bool { offset >= data.count }

    mutating func seek(to newOffset: Int) { offset = newOffset }

    /// One unaligned load at `offset` (relative to the start of `data`),
    /// instead of a `Data` subscript — and its representation dispatch —
    /// per byte. Callers have bounds-checked.
    @inline(__always)
    private func load<T: FixedWidthInteger>(_: T.Type, at byteOffset: Int) -> T {
        data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: byteOffset, as: T.self) }
    }

    mutating func u16() -> UInt16? {
        guard remaining >= 2 else { return nil }
        defer { offset += 2 }
        let raw = load(UInt16.self, at: offset)
        return bigEndian ? UInt16(bigEndian: raw) : UInt16(littleEndian: raw)
    }

    mutating func u32() -> UInt32? {
        guard remaining >= 4 else { return nil }
        defer { offset += 4 }
        let raw = load(UInt32.self, at: offset)
        return bigEndian ? UInt32(bigEndian: raw) : UInt32(littleEndian: raw)
    }

    /// Reads `N` consecutive `UInt32`s with one buffer access — the fixed
    /// fields of a pcap record header or pcapng Enhanced Packet Block — and
    /// advances past them; `nil` (without advancing) if too few bytes remain.
    @inline(__always)
    private mutating func u32s(_ count: Int, into body: (UnsafeRawBufferPointer, Int, Bool) -> Void) -> Bool {
        guard remaining >= 4 * count else { return false }
        let start = offset
        let big = bigEndian
        data.withUnsafeBytes { body($0, start, big) }
        offset += 4 * count
        return true
    }

    @inline(__always)
    private static func word(_ raw: UnsafeRawBufferPointer, _ at: Int, _ big: Bool) -> UInt32 {
        let value = raw.loadUnaligned(fromByteOffset: at, as: UInt32.self)
        return big ? UInt32(bigEndian: value) : UInt32(littleEndian: value)
    }

    /// Four `UInt32`s (a classic pcap record header) in one buffer access.
    mutating func u32x4() -> (UInt32, UInt32, UInt32, UInt32)? {
        var result: (UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0)
        let ok = u32s(4) { raw, at, big in
            result = (
                Self.word(raw, at, big), Self.word(raw, at + 4, big),
                Self.word(raw, at + 8, big), Self.word(raw, at + 12, big))
        }
        return ok ? result : nil
    }

    /// Five `UInt32`s (the fixed part of an Enhanced Packet Block body).
    mutating func u32x5() -> (UInt32, UInt32, UInt32, UInt32, UInt32)? {
        var result: (UInt32, UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0, 0)
        let ok = u32s(5) { raw, at, big in
            result = (
                Self.word(raw, at, big), Self.word(raw, at + 4, big), Self.word(raw, at + 8, big),
                Self.word(raw, at + 12, big), Self.word(raw, at + 16, big))
        }
        return ok ? result : nil
    }

    /// The four bytes at the cursor read big-endian (`asBigEndian`) or
    /// little-endian, without advancing; `nil` if fewer than four remain.
    func peekU32(asBigEndian: Bool) -> UInt32? {
        guard remaining >= 4 else { return nil }
        let raw = load(UInt32.self, at: offset)
        return asBigEndian ? UInt32(bigEndian: raw) : UInt32(littleEndian: raw)
    }

    mutating func bytes(_ count: Int) -> Data? {
        guard count >= 0, remaining >= count else { return nil }
        let start = base + offset
        defer { offset += count }
        return data[start..<(start + count)]
    }

    /// Advances past `count` bytes and returns where they start (relative to
    /// the start of `data`), without materializing them; `nil` (without
    /// advancing) if too few remain.
    @inline(__always)
    mutating func take(_ count: Int) -> Int? {
        guard count >= 0, remaining >= count else { return nil }
        defer { offset += count }
        return offset
    }

    /// The `count` bytes at relative offset `start`, as a slice of `data`.
    @inline(__always)
    func slice(at start: Int, count: Int) -> Data {
        data[(base + start)..<(base + start + count)]
    }

    @discardableResult
    mutating func skip(_ count: Int) -> Bool {
        guard count >= 0, remaining >= count else { return false }
        offset += count
        return true
    }
}

/// One packet located in a capture buffer: where its bytes are (relative to
/// the start of the buffer) and its metadata, without the bytes themselves.
struct CapturePacketRecord {
    let offset: Int
    let length: Int
    let info: CaptureInfo
    let linkType: LinkType
}

/// Incremental, constant-memory parser over a classic pcap or pcapng buffer
/// (including memory-mapped files). Each call to ``next()`` parses and returns
/// only the next packet; ``nextRecord()`` locates it without touching its bytes.
struct CaptureFileCursor: Sendable {
    private struct Interface: Sendable {
        let linkType: LinkType
        /// Most bytes captured per packet; 0 means no limit.
        let snapshotLength: UInt32
        let clock: Clock
    }

    /// How an interface's timestamps turn into nanoseconds since 1970.
    private struct Clock: Sendable {
        /// Tick-to-nanosecond conversion from `if_tsresol` (default 1e-6).
        var resolution = PcapNGTimestampResolution.microseconds
        /// `if_tsoffset`: seconds to add to every timestamp.
        var offsetSeconds: Int64 = 0

        /// Takes in the options that describe the clock.
        mutating func read(_ option: BlockOption, bigEndian: Bool) {
            switch option.code {
            case 9:  // if_tsresol
                if let code = option.value.first { resolution = PcapNGTimestampResolution(code: code) }
            case 14:  // if_tsoffset
                if let bits = CaptureFileCursor.readUInt64Option(option.value, bigEndian: bigEndian) {
                    offsetSeconds = Int64(bitPattern: bits)
                }
            default: break
            }
        }

        /// Saturates at the limits of `Int64`.
        func nanoseconds(fromTicks ticks: UInt64) -> Int64 {
            let time = resolution.nanoseconds(fromTicks: ticks)
            if offsetSeconds == 0 { return time }
            let (offset, tooLarge) = offsetSeconds.multipliedReportingOverflow(by: 1_000_000_000)
            let (sum, overflow) = time.addingReportingOverflow(offset)
            if tooLarge || overflow { return offsetSeconds < 0 ? .min : .max }
            return sum
        }
    }

    private struct BlockOption {
        let code: UInt16
        let value: Data
    }

    let format: CaptureFileFormat
    private(set) var linkType: LinkType
    /// Whether each packet's bytes are copied out (`true`) or returned as a
    /// slice sharing the file's storage (`false`); see
    /// ``CaptureFileReader/init(data:copiesPacketData:)``.
    let copiesPacketData: Bool

    private var reader: EndianReader
    // Classic pcap state: nanoseconds per sub-second tick (1000 for the
    // microsecond magic, 1 for the nanosecond magic).
    private let classicNanosecondsPerTick: Int64
    // PcapNG state.
    private var interfaces: [Interface] = []

    init(data: Data, copiesPacketData: Bool = true) throws {
        self.copiesPacketData = copiesPacketData
        guard let detected = CaptureFile.detectFormat(data) else {
            throw CaptureFileError.unrecognizedFormat
        }
        self.format = detected
        let b = data.startIndex

        switch detected {
        case .pcap:
            let magic =
                UInt32(data[b]) << 24 | UInt32(data[b + 1]) << 16
                | UInt32(data[b + 2]) << 8 | UInt32(data[b + 3])
            let bigEndian = (magic == 0xA1B2_C3D4 || magic == 0xA1B2_3C4D)
            let nanosecond = (magic == 0xA1B2_3C4D || magic == 0x4D3C_B2A1)
            var r = EndianReader(data, bigEndian: bigEndian)
            guard r.skip(4),
                r.u16() != nil,  // version major
                r.u16() != nil,  // version minor
                r.u32() != nil,  // thiszone
                r.u32() != nil,  // sigfigs
                r.u32() != nil,  // snaplen
                let network = r.u32()
            else { throw CaptureFileError.truncatedHeader }
            self.reader = r
            self.linkType = LinkType(pcapNetworkField: network)
            self.classicNanosecondsPerTick = nanosecond ? 1 : 1_000

        case .pcapng:
            guard data.count >= 12 else { throw CaptureFileError.truncatedHeader }
            let bigEndian = try Self.sectionEndianness(data: data, shbOffset: 0)
            self.reader = EndianReader(data, bigEndian: bigEndian)
            self.classicNanosecondsPerTick = 1_000
            self.linkType = LinkType(rawValue: 1)
            // Read ahead to the first interface block, so that `linkType` is
            // known as soon as the reader is open. Other blocks (names,
            // secrets) may come before it; packets cannot.
            while interfaces.isEmpty, let type = peekBlockType(), !Self.isPacketBlock(type) {
                if !consumeNonPacketBlock() { break }
            }
            if let first = interfaces.first {
                self.linkType = first.linkType
            }
        }
    }

    /// The buffer being parsed (the whole capture).
    var data: Data { reader.data }

    func matchesClassic(_ precision: TimestampPrecision) -> Bool {
        format == .pcap && !reader.bigEndian && classicNanosecondsPerTick == precision.nanosecondsPerTick
    }

    mutating func next() -> CapturedPacket? {
        guard let record = nextRecord() else { return nil }
        let payload = reader.slice(at: record.offset, count: record.length)
        return CapturedPacket(
            data: copiesPacketData ? Data(payload) : payload,
            info: record.info, linkType: record.linkType)
    }

    /// Locates the next packet and advances past it.
    @inline(__always)
    mutating func nextRecord() -> CapturePacketRecord? {
        let record: CapturePacketRecord?
        switch format {
        case .pcap: record = nextClassic()
        case .pcapng: record = nextPcapNG()
        }
        // The end, or bytes that do not hold a whole record. Stay at the end:
        // reading on from the middle of a record would invent packets.
        if record == nil { reader.seek(to: reader.data.count) }
        return record
    }

    // MARK: - Classic pcap

    private mutating func nextClassic() -> CapturePacketRecord? {
        guard let (seconds, subseconds, capturedLength, originalLength) = reader.u32x4()
        else { return nil }
        guard let payload = reader.take(Int(capturedLength)) else { return nil }

        // Exact integer nanoseconds. The header fields are unsigned 32-bit,
        // so this cannot overflow (at most ~4.3e18 + 4.3e12).
        let nanoseconds =
            Int64(seconds) &* 1_000_000_000 &+ Int64(subseconds) &* classicNanosecondsPerTick
        return CapturePacketRecord(
            offset: payload, length: Int(capturedLength),
            info: CaptureInfo(
                timestampNanoseconds: nanoseconds,
                captureLength: Int(capturedLength),
                originalLength: Int(originalLength)),
            linkType: linkType)
    }

    // MARK: - PcapNG

    private static func sectionEndianness(data: Data, shbOffset: Int) throws -> Bool {
        guard shbOffset + 12 <= data.count else { throw CaptureFileError.truncatedHeader }
        let b = data.startIndex + shbOffset
        let bomBig =
            UInt32(data[b + 8]) << 24 | UInt32(data[b + 9]) << 16
            | UInt32(data[b + 10]) << 8 | UInt32(data[b + 11])
        if bomBig == 0x1A2B_3C4D { return true }
        if bomBig == 0x4D3C_2B1A { return false }
        throw CaptureFileError.malformed("bad pcapng byte-order magic")
    }

    private func peekBlockType() -> UInt32? {
        guard reader.remaining >= 12, let be = reader.peekU32(asBigEndian: true) else { return nil }
        // SHB magic 0x0A0D0D0A is palindromic across byte orders.
        if be == 0x0A0D_0D0A { return be }
        return reader.bigEndian ? be : be.byteSwapped
    }

    private static func isPacketBlock(_ type: UInt32) -> Bool { type == 2 || type == 3 || type == 6 }

    /// Reads one block that is not a packet; `false`, without moving, when it
    /// is damaged.
    private mutating func consumeNonPacketBlock() -> Bool {
        let blockStart = reader.offset
        guard let peeked = peekBlockType() else { return false }
        if peeked == 0x0A0D_0D0A {
            // Each SHB establishes its own byte order before reading blockTotalLength.
            guard let newEndian = try? Self.sectionEndianness(data: reader.data, shbOffset: blockStart)
            else { return false }
            reader.bigEndian = newEndian
        }
        guard let blockType = reader.u32(), let blockTotalLength = reader.u32(),
            blockTotalLength >= 12, blockTotalLength % 4 == 0,
            blockStart + Int(blockTotalLength) <= reader.data.count
        else {
            reader.seek(to: blockStart)
            return false
        }
        let bodyLength = Int(blockTotalLength) - 12

        switch blockType {
        case 0x0A0D_0D0A:
            interfaces.removeAll()
        case 0x0000_0001:
            if let iface = Self.parseInterface(&reader, bodyLength: bodyLength) {
                interfaces.append(iface)
            }
        default:
            break
        }
        reader.seek(to: blockStart + Int(blockTotalLength))
        return true
    }

    private mutating func nextPcapNG() -> CapturePacketRecord? {
        while reader.remaining >= 12 {
            let blockStart = reader.offset
            if peekBlockType() == 0x0A0D_0D0A {
                guard let newEndian = try? Self.sectionEndianness(
                    data: reader.data, shbOffset: blockStart)
                else { return nil }
                reader.bigEndian = newEndian
            }
            guard let blockType = reader.u32(), let blockTotalLength = reader.u32(),
                blockTotalLength >= 12, blockTotalLength % 4 == 0,
                blockStart + Int(blockTotalLength) <= reader.data.count
            else { return nil }
            let bodyLength = Int(blockTotalLength) - 12
            let nextBlock = blockStart + Int(blockTotalLength)

            var emitted: CapturePacketRecord?
            switch blockType {
            case 0x0000_0001:  // Interface Description Block
                if let iface = Self.parseInterface(&reader, bodyLength: bodyLength) {
                    interfaces.append(iface)
                }
            case 0x0000_0006:  // Enhanced Packet Block
                emitted = Self.parseEnhancedPacket(
                    &reader, bodyLength: bodyLength, interfaces: interfaces, isObsoleteForm: false)
            case 0x0000_0002:  // Packet Block, which old files have instead
                emitted = Self.parseEnhancedPacket(
                    &reader, bodyLength: bodyLength, interfaces: interfaces, isObsoleteForm: true)
            case 0x0000_0003:  // Simple Packet Block
                emitted = Self.parseSimplePacket(
                    &reader, bodyLength: bodyLength, interfaces: interfaces)
            case 0x0A0D_0D0A:  // new Section Header Block: interfaces reset
                interfaces.removeAll()
            default:
                break
            }

            reader.seek(to: nextBlock)
            if let emitted { return emitted }
        }
        return nil
    }

    private static func parseInterface(_ reader: inout EndianReader, bodyLength: Int) -> Interface? {
        guard bodyLength >= 8 else { return nil }
        let bodyStart = reader.offset
        guard let linkTypeValue = reader.u16(),
            reader.u16() != nil,  // reserved
            let snapshotLength = reader.u32()
        else { return nil }

        var clock = Clock()
        let bigEndian = reader.bigEndian
        let optionsConsumed = reader.offset - bodyStart
        forEachOption(&reader, available: bodyLength - optionsConsumed) {
            clock.read($0, bigEndian: bigEndian)
        }
        return Interface(
            linkType: LinkType(fileValue: Int32(linkTypeValue)),
            snapshotLength: snapshotLength,
            clock: clock)
    }

    /// An Enhanced Packet Block, or the obsolete Packet Block: the same but for
    /// its first word, which holds a 16-bit interface ID and a drop count.
    private static func parseEnhancedPacket(
        _ reader: inout EndianReader, bodyLength: Int, interfaces: [Interface], isObsoleteForm: Bool
    ) -> CapturePacketRecord? {
        let bodyStart = reader.offset
        guard bodyLength >= 20,
            let (firstWord, tsHigh, tsLow, capturedLength, originalLength) = reader.u32x5(),
            Int(capturedLength) <= bodyLength - 20,
            let payload = reader.take(Int(capturedLength))
        else { return nil }

        var interfaceID = firstWord
        if isObsoleteForm { interfaceID = reader.bigEndian ? firstWord >> 16 : firstWord & 0xFFFF }

        // Skip 32-bit alignment padding after packet data, then parse optional EPB options.
        let padding = (4 - Int(capturedLength) % 4) % 4
        var comment: String?
        var direction: PacketDirection?
        if reader.skip(padding) {
            let consumed = reader.offset - bodyStart
            if consumed < bodyLength {
                let bigEndian = reader.bigEndian
                forEachOption(&reader, available: bodyLength - consumed) { option in
                    switch option.code {
                    case 1:  // opt_comment
                        let text = String(decoding: option.value, as: UTF8.self)
                        if let existing = comment {
                            comment = existing + "\n" + text
                        } else {
                            comment = text
                        }
                    case 2 where option.value.count >= 4:  // epb_flags
                        var flagReader = EndianReader(option.value, bigEndian: bigEndian)
                        if let flags = flagReader.u32() {
                            switch flags & 0x03 {
                            case 1: direction = .inbound
                            case 2: direction = .outbound
                            default: break
                            }
                        }
                    default:
                        break
                    }
                }
            }
        }

        let interface = interfaces.indices.contains(Int(interfaceID))
            ? interfaces[Int(interfaceID)] : interfaces.first
        let ticks = UInt64(tsHigh) << 32 | UInt64(tsLow)
        let nanoseconds = (interface?.clock ?? Clock()).nanoseconds(fromTicks: ticks)

        return CapturePacketRecord(
            offset: payload, length: Int(capturedLength),
            info: CaptureInfo(
                timestampNanoseconds: nanoseconds,
                captureLength: Int(capturedLength),
                originalLength: Int(originalLength),
                interfaceID: interfaceID,
                comment: comment,
                direction: direction),
            linkType: interface?.linkType ?? LinkType(rawValue: 1))
    }

    private static func parseSimplePacket(
        _ reader: inout EndianReader, bodyLength: Int, interfaces: [Interface]
    ) -> CapturePacketRecord? {
        guard bodyLength >= 4, let originalLength = reader.u32() else { return nil }
        let available = bodyLength - 4
        // The block has no captured length of its own: it is the original
        // length cut to the interface's snap length. What is left of the block
        // is padding.
        var captured = Swift.min(Int(originalLength), Swift.max(0, available))
        if let limit = interfaces.first?.snapshotLength, limit > 0 {
            captured = Swift.min(captured, Int(limit))
        }
        guard let payload = reader.take(captured) else { return nil }
        // A Simple Packet Block carries no timestamp; report the Unix epoch.
        return CapturePacketRecord(
            offset: payload, length: captured,
            info: CaptureInfo(
                timestampNanoseconds: 0,
                captureLength: captured, originalLength: Int(originalLength)),
            linkType: interfaces.first?.linkType ?? LinkType(rawValue: 1))
    }

    /// Parses a Name Resolution Block (NRB, type `0x00000004`) body.
    static func parseNameResolution(_ reader: inout EndianReader, bodyLength: Int)
        -> [PcapNGNameRecord]
    {
        guard bodyLength >= 4 else { return [] }
        let end = reader.offset + bodyLength
        var records: [PcapNGNameRecord] = []

        while reader.offset + 4 <= end {
            guard let recordType = reader.u16(), let recordLength = reader.u16() else { break }
            if recordType == 0 { break }  // nrb_record_end
            let len = Int(recordLength)
            guard reader.offset + len <= end, let rawValue = reader.bytes(len) else { break }
            let padding = (4 - len % 4) % 4
            if reader.offset + padding <= end { _ = reader.skip(padding) }

            switch recordType {
            case 1 where rawValue.count >= 4:  // nrb_record_ipv4
                let base = rawValue.startIndex
                let address = IPv4Address(
                    rawValue[base], rawValue[base + 1], rawValue[base + 2], rawValue[base + 3])
                let names = splitNullTerminatedStrings(rawValue[(base + 4)...])
                records.append(.ipv4(address, names: names))
            case 2 where rawValue.count >= 16:  // nrb_record_ipv6
                let base = rawValue.startIndex
                if let address = IPv6Address(rawValue[base..<(base + 16)]) {
                    let names = splitNullTerminatedStrings(rawValue[(base + 16)...])
                    records.append(.ipv6(address, names: names))
                }
            default:
                break
            }
        }
        return records
    }

    /// Parses a Decryption Secrets Block (DSB, type `0x0000000A`) body.
    static func parseDecryptionSecrets(_ reader: inout EndianReader, bodyLength: Int)
        -> PcapNGDecryptionSecrets?
    {
        guard bodyLength >= 8,
            let secretsType = reader.u32(),
            let secretsLength = reader.u32(),
            Int(secretsLength) <= bodyLength - 8,
            let payload = reader.bytes(Int(secretsLength))
        else { return nil }
        return PcapNGDecryptionSecrets(secretsType: secretsType, data: Data(payload))
    }

    private static func splitNullTerminatedStrings(_ slice: Data) -> [String] {
        var names: [String] = []
        var current: [UInt8] = []
        for byte in slice {
            if byte == 0 {
                if !current.isEmpty, let str = String(bytes: current, encoding: .utf8) {
                    names.append(str)
                }
                current.removeAll(keepingCapacity: true)
            } else {
                current.append(byte)
            }
        }
        if !current.isEmpty, let str = String(bytes: current, encoding: .utf8) {
            names.append(str)
        }
        return names
    }

    private static func parseInterfaceDescription(
        _ reader: inout EndianReader, bodyLength: Int, id: UInt32
    ) -> (PcapNGInterfaceDescription, Clock)? {
        guard bodyLength >= 8 else { return nil }
        let bodyStart = reader.offset
        guard let linkTypeValue = reader.u16(),
            reader.u16() != nil,  // reserved
            let snapLen = reader.u32()
        else { return nil }

        var name: String?
        var desc: String?
        var os: String?
        var clock = Clock()
        let bigEndian = reader.bigEndian

        let consumed = reader.offset - bodyStart
        forEachOption(&reader, available: bodyLength - consumed) { option in
            switch option.code {
            case 2:  // if_name
                name = String(decoding: option.value, as: UTF8.self)
            case 3:  // if_description
                desc = String(decoding: option.value, as: UTF8.self)
            case 12:  // if_os
                os = String(decoding: option.value, as: UTF8.self)
            default:
                clock.read(option, bigEndian: bigEndian)
            }
        }
        let description = PcapNGInterfaceDescription(
            id: id,
            linkType: LinkType(fileValue: Int32(linkTypeValue)),
            snapshotLength: snapLen,
            name: name,
            description: desc,
            os: os,
            timestampResolutionSeconds: clock.resolution.secondsPerTick)
        return (description, clock)
    }

    private static func readUInt64Option(_ data: Data, bigEndian: Bool) -> UInt64? {
        guard data.count >= 8 else { return nil }
        var r = EndianReader(data, bigEndian: bigEndian)
        guard let w0 = r.u32(), let w1 = r.u32() else { return nil }
        return bigEndian
            ? (UInt64(w0) << 32 | UInt64(w1))
            : (UInt64(w1) << 32 | UInt64(w0))
    }

    private static func parseInterfaceStatistics(
        _ reader: inout EndianReader, bodyLength: Int,
        clocksByID: [UInt32: Clock]
    ) -> PcapNGInterfaceStatistics? {
        guard bodyLength >= 12 else { return nil }
        let bodyStart = reader.offset
        guard let interfaceID = reader.u32(),
            let tsHigh = reader.u32(),
            let tsLow = reader.u32()
        else { return nil }

        let ticks = UInt64(tsHigh) << 32 | UInt64(tsLow)
        let timestampNanoseconds = (clocksByID[interfaceID] ?? Clock()).nanoseconds(fromTicks: ticks)

        var received: UInt64?
        var dropped: UInt64?
        var filterAccepted: UInt64?
        var osDropped: UInt64?
        var deliveredToUser: UInt64?

        let bigEndian = reader.bigEndian
        let consumed = reader.offset - bodyStart
        forEachOption(&reader, available: bodyLength - consumed) { option in
            switch option.code {
            case 4: received = readUInt64Option(option.value, bigEndian: bigEndian)
            case 5: dropped = readUInt64Option(option.value, bigEndian: bigEndian)
            case 6: filterAccepted = readUInt64Option(option.value, bigEndian: bigEndian)
            case 7: osDropped = readUInt64Option(option.value, bigEndian: bigEndian)
            case 8: deliveredToUser = readUInt64Option(option.value, bigEndian: bigEndian)
            default: break
            }
        }

        return PcapNGInterfaceStatistics(
            interfaceID: interfaceID,
            timestampNanoseconds: timestampNanoseconds,
            received: received,
            dropped: dropped,
            filterAccepted: filterAccepted,
            osDropped: osDropped,
            deliveredToUser: deliveredToUser)
    }

    /// Scans a pcapng buffer for all IDBs, ISBs, NRBs, and DSBs, skipping packet
    /// bodies in O(blocks) time.
    static func scanPcapNGFullMetadata(data: Data) throws -> PcapNGMetadata {
        guard let detected = CaptureFile.detectFormat(data) else {
            throw CaptureFileError.unrecognizedFormat
        }
        guard detected == .pcapng else {
            return PcapNGMetadata(
                interfaceDescriptions: [], interfaceStatistics: [],
                nameRecords: [], decryptionSecrets: [])
        }
        guard data.count >= 12 else { throw CaptureFileError.truncatedHeader }
        let initialEndian = try sectionEndianness(data: data, shbOffset: 0)
        var r = EndianReader(data, bigEndian: initialEndian)
        var interfaceDescriptions: [PcapNGInterfaceDescription] = []
        var interfaceStatistics: [PcapNGInterfaceStatistics] = []
        var nameRecords: [PcapNGNameRecord] = []
        var secrets: [PcapNGDecryptionSecrets] = []
        var sectionInterfaceCount: UInt32 = 0
        var clocksByID: [UInt32: Clock] = [:]

        while r.remaining >= 12 {
            let blockStart = r.offset
            let b = data.startIndex + blockStart
            let beType =
                UInt32(data[b]) << 24 | UInt32(data[b + 1]) << 16 | UInt32(data[b + 2]) << 8
                | UInt32(data[b + 3])
            if beType == 0x0A0D_0D0A {
                guard let newEndian = try? sectionEndianness(data: data, shbOffset: blockStart)
                else { break }
                r.bigEndian = newEndian
            }
            guard let blockType = r.u32(), let blockTotalLength = r.u32(),
                blockTotalLength >= 12, blockTotalLength % 4 == 0,
                blockStart + Int(blockTotalLength) <= data.count
            else { break }
            let bodyLength = Int(blockTotalLength) - 12
            let nextBlock = blockStart + Int(blockTotalLength)

            switch blockType {
            case 0x0A0D_0D0A:  // SHB resets per-section interface ID counter
                sectionInterfaceCount = 0
                clocksByID.removeAll(keepingCapacity: true)
            case 0x0000_0001:  // Interface Description Block
                if let parsed = parseInterfaceDescription(
                    &r, bodyLength: bodyLength, id: sectionInterfaceCount)
                {
                    let (idb, clock) = parsed
                    interfaceDescriptions.append(idb)
                    clocksByID[idb.id] = clock
                    sectionInterfaceCount += 1
                }
            case 0x0000_0004:  // Name Resolution Block
                nameRecords.append(contentsOf: parseNameResolution(&r, bodyLength: bodyLength))
            case 0x0000_0005:  // Interface Statistics Block
                if let isb = parseInterfaceStatistics(
                    &r, bodyLength: bodyLength, clocksByID: clocksByID)
                {
                    interfaceStatistics.append(isb)
                }
            case 0x0000_000A:  // Decryption Secrets Block
                if let dsb = parseDecryptionSecrets(&r, bodyLength: bodyLength) {
                    secrets.append(dsb)
                }
            default:
                break
            }
            r.seek(to: nextBlock)
        }
        return PcapNGMetadata(
            interfaceDescriptions: interfaceDescriptions,
            interfaceStatistics: interfaceStatistics,
            nameRecords: nameRecords,
            decryptionSecrets: secrets)
    }

    /// Scans a pcapng buffer for all Name Resolution Blocks and Decryption
    /// Secrets Blocks, skipping packet bodies in O(blocks) time.
    static func scanPcapNGMetadata(data: Data) throws -> (
        nameRecords: [PcapNGNameRecord], decryptionSecrets: [PcapNGDecryptionSecrets]
    ) {
        let full = try scanPcapNGFullMetadata(data: data)
        return (full.nameRecords, full.decryptionSecrets)
    }

    /// Walks an options list (code/length/value, 4-byte-padded, terminated by
    /// code 0) from the current position, strictly bounded to `available`
    /// bytes. The values are slices of the file.
    private static func forEachOption(
        _ reader: inout EndianReader, available: Int, _ body: (BlockOption) -> Void
    ) {
        let end = reader.offset + available
        while reader.offset + 4 <= end {
            guard let code = reader.u16(), let length = reader.u16() else { break }
            if code == 0 { break }  // opt_endofopt
            let len = Int(length)
            guard reader.offset + len <= end, let value = reader.bytes(len) else { break }
            body(BlockOption(code: code, value: value))
            let padding = (4 - len % 4) % 4
            guard reader.offset + padding <= end, reader.skip(padding) else { break }
        }
    }
}

/// Pure-Swift reading of capture files, with no libpcap dependency.
///
/// Both classic pcap (either byte order, microsecond or nanosecond
/// timestamps) and pcapng (Section Header / Interface Description / Enhanced
/// & Simple Packet blocks and the obsolete Packet Block, including multi-section byte-order changes) are
/// supported, with per-interface link types and timestamp resolutions. A
/// truncated tail is tolerated: whole packets read so far are returned rather
/// than throwing.
public enum CaptureFile {
    /// Detects the container format from the leading bytes, or `nil` if the
    /// bytes match neither format.
    public static func detectFormat(_ data: Data) -> CaptureFileFormat? {
        guard data.count >= 4 else { return nil }
        let b = data.startIndex
        let word = UInt32(data[b]) << 24 | UInt32(data[b + 1]) << 16 | UInt32(data[b + 2]) << 8
            | UInt32(data[b + 3])
        // The pcapng SHB block type 0x0A0D0D0A reads identically either way.
        if word == 0x0A0D_0D0A { return .pcapng }
        switch word {
        case 0xA1B2_C3D4, 0xD4C3_B2A1, 0xA1B2_3C4D, 0x4D3C_B2A1: return .pcap
        default: return nil
        }
    }

    /// Detects the container format of the file at `url` by reading only its
    /// first 4 magic bytes (without mapping or loading the file).
    public static func detectFormat(contentsOf url: URL) throws -> CaptureFileFormat? {
        let handle: FileHandle
        do {
            handle = try FileHandle(forReadingFrom: url)
        } catch {
            throw CaptureFileError.openFailure(url, error)
        }
        defer { try? handle.close() }
        let magic = try handle.read(upToCount: 4) ?? Data()
        return detectFormat(magic)
    }

    /// Reads every packet from the file at `url` (memory-mapped).
    /// - Throws: ``CaptureFileError``.
    public static func read(contentsOf url: URL) throws -> [CapturedPacket] {
        try read(CaptureFileError.mappedContents(of: url))
    }

    /// Reads every packet from an in-memory capture.
    public static func read(_ data: Data) throws -> [CapturedPacket] {
        var cursor = try CaptureFileCursor(data: data)
        var packets: [CapturedPacket] = []
        while let packet = cursor.next() {
            packets.append(packet)
        }
        return packets
    }

    /// Extracts all pcapng Name Resolution Block records and Decryption Secrets
    /// Blocks from `data` without decoding packet payloads. Returns empty arrays
    /// for classic `.pcap` files.
    public static func readPcapNGMetadata(_ data: Data) throws -> (
        nameRecords: [PcapNGNameRecord], decryptionSecrets: [PcapNGDecryptionSecrets]
    ) {
        try CaptureFileCursor.scanPcapNGMetadata(data: data)
    }

    /// Extracts all pcapng metadata blocks (Interface Description Blocks,
    /// Interface Statistics Blocks, Name Resolution Blocks, and Decryption
    /// Secrets Blocks) from `data` in O(blocks) time.
    public static func readPcapNGFullMetadata(_ data: Data) throws -> PcapNGMetadata {
        try CaptureFileCursor.scanPcapNGFullMetadata(data: data)
    }
}
