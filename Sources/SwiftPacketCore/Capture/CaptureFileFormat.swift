import Foundation

/// A capture-file container format.
public enum CaptureFileFormat: Sendable, Hashable {
    /// Classic libpcap `.pcap` (a global header followed by packet records).
    case pcap
    /// PcapNG `.pcapng` (a block stream; what Wireshark writes by default).
    case pcapng
}

/// A Name Resolution Block (NRB, block type `0x00000004`) record from a pcapng file.
public enum PcapNGNameRecord: Sendable, Hashable {
    /// IPv4 address (`nrb_record_ipv4`, type 1) with one or more hostnames.
    case ipv4(IPv4Address, names: [String])
    /// IPv6 address (`nrb_record_ipv6`, type 2) with one or more hostnames.
    case ipv6(IPv6Address, names: [String])
}

/// A Decryption Secrets Block (DSB, block type `0x0000000A`) from a pcapng file,
/// such as embedded TLS `SSLKEYLOGFILE` secrets or WireGuard keys.
public struct PcapNGDecryptionSecrets: Sendable, Hashable {
    /// TLS Key Log (`"TLSK"`, `0x544C534B`).
    public static let tlsKeyLogType: UInt32 = 0x544C_534B
    /// WireGuard Key Log (`"WGKL"`, `0x57474B4C`).
    public static let wireGuardKeyLogType: UInt32 = 0x5747_4B4C

    /// Four-byte secrets type identifier (e.g. ``tlsKeyLogType``).
    public let secretsType: UInt32
    /// Raw secrets payload bytes.
    public let data: Data

    /// UTF-8 string view of ``data`` (convenient for key log formats).
    public var utf8String: String? { String(data: data, encoding: .utf8) }

    public init(secretsType: UInt32, data: Data) {
        self.secretsType = secretsType
        self.data = data
    }
}

/// An Interface Description Block (IDB, block type `0x00000001`) from a pcapng file.
public struct PcapNGInterfaceDescription: Sendable, Hashable {
    /// Zero-based interface index within its pcapng section.
    public let id: UInt32
    /// Link-layer header type (`DLT_*`).
    public let linkType: LinkType
    /// Snapshot length in bytes (`snaplen`).
    public let snapshotLength: UInt32
    /// Optional interface name (`if_name`, option 2).
    public let name: String?
    /// Optional human-readable interface description (`if_description`, option 3).
    public let description: String?
    /// Optional capturing operating system name (`if_os`, option 12).
    public let os: String?
    /// Timestamp resolution in seconds per tick (`if_tsresol`, option 9; default `1e-6`).
    public let timestampResolutionSeconds: Double

    public init(
        id: UInt32,
        linkType: LinkType,
        snapshotLength: UInt32,
        name: String? = nil,
        description: String? = nil,
        os: String? = nil,
        timestampResolutionSeconds: Double = 1e-6
    ) {
        self.id = id
        self.linkType = linkType
        self.snapshotLength = snapshotLength
        self.name = name
        self.description = description
        self.os = os
        self.timestampResolutionSeconds = timestampResolutionSeconds
    }
}

/// An Interface Statistics Block (ISB, block type `0x00000005`) from a pcapng file.
public struct PcapNGInterfaceStatistics: Sendable, Hashable {
    /// Interface ID to which these statistics apply.
    public let interfaceID: UInt32
    /// When the statistics snapshot was recorded, in nanoseconds since the
    /// Unix epoch, converted exactly from the interface's `if_tsresol` ticks
    /// (see ``CaptureInfo/timestampNanoseconds``).
    public let timestampNanoseconds: Int64
    /// When the statistics snapshot was recorded, as a (lossy) `Date`.
    public var timestamp: Date { CaptureInfo.date(fromNanoseconds: timestampNanoseconds) }
    /// Packets received by the interface (`isb_ifrecv`, option 4).
    public let received: UInt64?
    /// Packets dropped by the interface (`isb_ifdrop`, option 5).
    public let dropped: UInt64?
    /// Packets accepted by the capture filter (`isb_filteraccept`, option 6).
    public let filterAccepted: UInt64?
    /// Packets dropped by the operating system (`isb_osdrop`, option 7).
    public let osDropped: UInt64?
    /// Packets delivered to the user application (`isb_usrdeliv`, option 8).
    public let deliveredToUser: UInt64?

    public init(
        interfaceID: UInt32,
        timestampNanoseconds: Int64,
        received: UInt64? = nil,
        dropped: UInt64? = nil,
        filterAccepted: UInt64? = nil,
        osDropped: UInt64? = nil,
        deliveredToUser: UInt64? = nil
    ) {
        self.interfaceID = interfaceID
        self.timestampNanoseconds = timestampNanoseconds
        self.received = received
        self.dropped = dropped
        self.filterAccepted = filterAccepted
        self.osDropped = osDropped
        self.deliveredToUser = deliveredToUser
    }

    /// Creates statistics with a `Date` timestamp, rounded to the nearest
    /// nanosecond (``CaptureInfo/nanoseconds(from:)``).
    public init(
        interfaceID: UInt32,
        timestamp: Date,
        received: UInt64? = nil,
        dropped: UInt64? = nil,
        filterAccepted: UInt64? = nil,
        osDropped: UInt64? = nil,
        deliveredToUser: UInt64? = nil
    ) {
        self.init(
            interfaceID: interfaceID,
            timestampNanoseconds: CaptureInfo.nanoseconds(from: timestamp),
            received: received, dropped: dropped, filterAccepted: filterAccepted,
            osDropped: osDropped, deliveredToUser: deliveredToUser)
    }
}

/// Complete non-packet metadata scanned from a pcapng capture file.
public struct PcapNGMetadata: Sendable, Hashable {
    public let interfaceDescriptions: [PcapNGInterfaceDescription]
    public let interfaceStatistics: [PcapNGInterfaceStatistics]
    public let nameRecords: [PcapNGNameRecord]
    public let decryptionSecrets: [PcapNGDecryptionSecrets]
}

/// An error reading a capture file.
public enum CaptureFileError: Error, Sendable, Equatable {
    /// The bytes are neither classic pcap nor pcapng.
    case unrecognizedFormat
    /// The file ends before a required header is complete.
    case truncatedHeader
    /// The file is structurally invalid.
    case malformed(String)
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

    @discardableResult
    mutating func skip(_ count: Int) -> Bool {
        guard count >= 0, remaining >= count else { return false }
        offset += count
        return true
    }
}

/// Incremental, constant-memory parser over a classic pcap or pcapng buffer
/// (including memory-mapped files). Each call to ``next()`` parses and returns
/// only the next packet.
struct CaptureFileCursor: Sendable {
    private struct Interface: Sendable {
        let linkType: LinkType
        /// Tick-to-nanosecond conversion from `if_tsresol` (default 1e-6).
        let resolution: PcapNGTimestampResolution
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
            self.linkType = LinkType(rawValue: Int32(truncatingIfNeeded: network))
            self.classicNanosecondsPerTick = nanosecond ? 1 : 1_000

        case .pcapng:
            guard data.count >= 12 else { throw CaptureFileError.truncatedHeader }
            let bigEndian = try Self.sectionEndianness(data: data, shbOffset: 0)
            self.reader = EndianReader(data, bigEndian: bigEndian)
            self.classicNanosecondsPerTick = 1_000
            self.linkType = LinkType(rawValue: 1)
            // Pre-scan initial SHB + leading IDBs (before the first packet block)
            // so `linkType` is known immediately upon opening the reader.
            while let peekType = peekBlockType(), peekType == 0x0A0D_0D0A || peekType == 0x0000_0001 {
                if !consumeNonPacketBlock() { break }
            }
            if let first = interfaces.first {
                self.linkType = first.linkType
            }
        }
    }

    mutating func next() -> CapturedPacket? {
        switch format {
        case .pcap: return nextClassic()
        case .pcapng: return nextPcapNG()
        }
    }

    // MARK: - Classic pcap

    private mutating func nextClassic() -> CapturedPacket? {
        guard let (seconds, subseconds, capturedLength, originalLength) = reader.u32x4()
        else { return nil }
        guard let payload = reader.bytes(Int(capturedLength)) else { return nil }

        // Exact integer nanoseconds. The header fields are unsigned 32-bit,
        // so this cannot overflow (at most ~4.3e18 + 4.3e12).
        let nanoseconds =
            Int64(seconds) &* 1_000_000_000 &+ Int64(subseconds) &* classicNanosecondsPerTick
        return CapturedPacket(
            data: copiesPacketData ? Data(payload) : payload,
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
        else { return false }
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

    private mutating func nextPcapNG() -> CapturedPacket? {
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

            var emitted: CapturedPacket?
            switch blockType {
            case 0x0000_0001:  // Interface Description Block
                if let iface = Self.parseInterface(&reader, bodyLength: bodyLength) {
                    interfaces.append(iface)
                }
            case 0x0000_0006:  // Enhanced Packet Block
                emitted = Self.parseEnhancedPacket(
                    &reader, bodyLength: bodyLength, interfaces: interfaces,
                    copiesPacketData: copiesPacketData)
            case 0x0000_0003:  // Simple Packet Block
                emitted = Self.parseSimplePacket(
                    &reader, bodyLength: bodyLength, interfaces: interfaces,
                    copiesPacketData: copiesPacketData)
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
            reader.u32() != nil   // snaplen
        else { return nil }

        // Options: default timestamp resolution is 1e-6 unless if_tsresol says.
        var resolution = PcapNGTimestampResolution.microseconds
        let optionsConsumed = reader.offset - bodyStart
        for option in parseOptions(&reader, available: bodyLength - optionsConsumed) {
            if option.code == 9, let first = option.value.first {  // if_tsresol
                resolution = PcapNGTimestampResolution(code: first)
            }
        }
        return Interface(
            linkType: LinkType(rawValue: Int32(truncatingIfNeeded: linkTypeValue)),
            resolution: resolution)
    }

    private static func parseEnhancedPacket(
        _ reader: inout EndianReader, bodyLength: Int, interfaces: [Interface],
        copiesPacketData: Bool
    ) -> CapturedPacket? {
        let bodyStart = reader.offset
        guard bodyLength >= 20,
            let (interfaceID, tsHigh, tsLow, capturedLength, originalLength) = reader.u32x5(),
            Int(capturedLength) <= bodyLength - 20,
            let payload = reader.bytes(Int(capturedLength))
        else { return nil }

        // Skip 32-bit alignment padding after packet data, then parse optional EPB options.
        let padding = (4 - Int(capturedLength) % 4) % 4
        var comment: String?
        var direction: PacketDirection?
        if reader.skip(padding) {
            let consumed = reader.offset - bodyStart
            if consumed < bodyLength {
                for option in parseOptions(&reader, available: bodyLength - consumed) {
                    switch option.code {
                    case 1:  // opt_comment
                        let text = String(decoding: option.value, as: UTF8.self)
                        if let existing = comment {
                            comment = existing + "\n" + text
                        } else {
                            comment = text
                        }
                    case 2 where option.value.count >= 4:  // epb_flags
                        var flagReader = EndianReader(option.value, bigEndian: reader.bigEndian)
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
        let nanoseconds = (interface?.resolution ?? .microseconds).nanoseconds(fromTicks: ticks)

        return CapturedPacket(
            data: copiesPacketData ? Data(payload) : payload,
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
        _ reader: inout EndianReader, bodyLength: Int, interfaces: [Interface],
        copiesPacketData: Bool
    ) -> CapturedPacket? {
        guard bodyLength >= 4, let originalLength = reader.u32() else { return nil }
        let available = bodyLength - 4
        let captured = Swift.min(Int(originalLength), Swift.max(0, available))
        guard let payload = reader.bytes(captured) else { return nil }
        // A Simple Packet Block carries no timestamp; report the Unix epoch.
        return CapturedPacket(
            data: copiesPacketData ? Data(payload) : payload,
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
    ) -> (PcapNGInterfaceDescription, PcapNGTimestampResolution)? {
        guard bodyLength >= 8 else { return nil }
        let bodyStart = reader.offset
        guard let linkTypeValue = reader.u16(),
            reader.u16() != nil,  // reserved
            let snapLen = reader.u32()
        else { return nil }

        var name: String?
        var desc: String?
        var os: String?
        var resolution = PcapNGTimestampResolution.microseconds

        let consumed = reader.offset - bodyStart
        for option in parseOptions(&reader, available: bodyLength - consumed) {
            switch option.code {
            case 2:  // if_name
                name = String(decoding: option.value, as: UTF8.self)
            case 3:  // if_description
                desc = String(decoding: option.value, as: UTF8.self)
            case 9:  // if_tsresol
                if let first = option.value.first {
                    resolution = PcapNGTimestampResolution(code: first)
                }
            case 12:  // if_os
                os = String(decoding: option.value, as: UTF8.self)
            default:
                break
            }
        }
        let description = PcapNGInterfaceDescription(
            id: id,
            linkType: LinkType(rawValue: Int32(truncatingIfNeeded: linkTypeValue)),
            snapshotLength: snapLen,
            name: name,
            description: desc,
            os: os,
            timestampResolutionSeconds: resolution.secondsPerTick)
        return (description, resolution)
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
        resolutionByID: [UInt32: PcapNGTimestampResolution]
    ) -> PcapNGInterfaceStatistics? {
        guard bodyLength >= 12 else { return nil }
        let bodyStart = reader.offset
        guard let interfaceID = reader.u32(),
            let tsHigh = reader.u32(),
            let tsLow = reader.u32()
        else { return nil }

        let ticks = UInt64(tsHigh) << 32 | UInt64(tsLow)
        let timestampNanoseconds = (resolutionByID[interfaceID] ?? .microseconds)
            .nanoseconds(fromTicks: ticks)

        var received: UInt64?
        var dropped: UInt64?
        var filterAccepted: UInt64?
        var osDropped: UInt64?
        var deliveredToUser: UInt64?

        let consumed = reader.offset - bodyStart
        for option in parseOptions(&reader, available: bodyLength - consumed) {
            switch option.code {
            case 4: received = readUInt64Option(option.value, bigEndian: reader.bigEndian)
            case 5: dropped = readUInt64Option(option.value, bigEndian: reader.bigEndian)
            case 6: filterAccepted = readUInt64Option(option.value, bigEndian: reader.bigEndian)
            case 7: osDropped = readUInt64Option(option.value, bigEndian: reader.bigEndian)
            case 8: deliveredToUser = readUInt64Option(option.value, bigEndian: reader.bigEndian)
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
        var resolutionByID: [UInt32: PcapNGTimestampResolution] = [:]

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
                resolutionByID.removeAll(keepingCapacity: true)
            case 0x0000_0001:  // Interface Description Block
                if let parsed = parseInterfaceDescription(
                    &r, bodyLength: bodyLength, id: sectionInterfaceCount)
                {
                    let (idb, resolution) = parsed
                    interfaceDescriptions.append(idb)
                    resolutionByID[idb.id] = resolution
                    sectionInterfaceCount += 1
                }
            case 0x0000_0004:  // Name Resolution Block
                nameRecords.append(contentsOf: parseNameResolution(&r, bodyLength: bodyLength))
            case 0x0000_0005:  // Interface Statistics Block
                if let isb = parseInterfaceStatistics(
                    &r, bodyLength: bodyLength, resolutionByID: resolutionByID)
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

    /// Parses an options list (code/length/value, 4-byte-padded, terminated by
    /// code 0) from the current position, strictly bounded to `available` bytes.
    private static func parseOptions(_ reader: inout EndianReader, available: Int)
        -> [BlockOption]
    {
        guard available >= 4 else { return [] }
        var options: [BlockOption] = []
        let end = reader.offset + available
        while reader.offset + 4 <= end {
            guard let code = reader.u16(), let length = reader.u16() else { break }
            if code == 0 { break }  // opt_endofopt
            let len = Int(length)
            guard reader.offset + len <= end, let value = reader.bytes(len) else { break }
            options.append(BlockOption(code: code, value: Data(value)))
            let padding = (4 - len % 4) % 4
            guard reader.offset + padding <= end, reader.skip(padding) else { break }
        }
        return options
    }
}

/// Pure-Swift reading of capture files, with no libpcap dependency.
///
/// Both classic pcap (either byte order, microsecond or nanosecond
/// timestamps) and pcapng (Section Header / Interface Description / Enhanced
/// & Simple Packet blocks, including multi-section byte-order changes) are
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
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let magic = try handle.read(upToCount: 4) ?? Data()
        return detectFormat(magic)
    }

    /// Reads every packet from the file at `url` (memory-mapped).
    public static func read(contentsOf url: URL) throws -> [CapturedPacket] {
        try read(Data(contentsOf: url, options: .mappedIfSafe))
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

/// A ``CaptureEngine`` that streams packets lazily from a ``CaptureFileCursor``,
/// keeping memory usage O(1) even for multi-gigabyte memory-mapped files.
final class StreamingCaptureEngine: CaptureEngine, @unchecked Sendable {
    let linkType: LinkType
    private let lock = NSLock()
    private var cursor: CaptureFileCursor

    init(cursor: CaptureFileCursor) {
        self.linkType = cursor.linkType
        self.cursor = cursor
    }

    func next() async throws -> CapturedPacket? {
        nextSynchronously()
    }

    /// Every remaining packet in a file is "already available", so a batch is
    /// simply the next `maxCount` packets, parsed under one lock.
    func nextBatch(maxCount: Int) async throws -> [CapturedPacket]? {
        nextBatchSynchronously(maxCount: max(1, maxCount))
    }

    private func nextSynchronously() -> CapturedPacket? {
        lock.lock()
        defer { lock.unlock() }
        return cursor.next()
    }

    private func nextBatchSynchronously(maxCount: Int) -> [CapturedPacket]? {
        lock.lock()
        defer { lock.unlock() }
        var batch: [CapturedPacket] = []
        batch.reserveCapacity(maxCount)
        while batch.count < maxCount, let packet = cursor.next() {
            batch.append(packet)
        }
        return batch.isEmpty ? nil : batch
    }
}
