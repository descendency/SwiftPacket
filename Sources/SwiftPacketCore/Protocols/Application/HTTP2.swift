import Foundation

// MARK: - HTTP/2 Frame Primitives & HPACK Decoder (SP-12)

/// HTTP/2 (RFC 9113) protocol constants and helpers.
public enum HTTP2 {
    /// The 24-byte HTTP/2 cleartext / TLS connection preface:
    /// `"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`.
    public static let connectionPreface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)

    /// Default initial `SETTINGS_MAX_FRAME_SIZE` (16,384 bytes per RFC 9113 §6.5.2).
    public static let defaultMaxFrameSize = 16_384

    /// Maximum legal `SETTINGS_MAX_FRAME_SIZE` (2^24 - 1 = 16,777,215 bytes).
    public static let absoluteMaxFrameSize = 16_777_215
}

/// An HTTP/2 frame type byte (RFC 9113 §6).
public struct HTTP2FrameType: RawRepresentable, Sendable, Hashable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let data = HTTP2FrameType(rawValue: 0x00)
    public static let headers = HTTP2FrameType(rawValue: 0x01)
    public static let priority = HTTP2FrameType(rawValue: 0x02)
    public static let rstStream = HTTP2FrameType(rawValue: 0x03)
    public static let settings = HTTP2FrameType(rawValue: 0x04)
    public static let pushPromise = HTTP2FrameType(rawValue: 0x05)
    public static let ping = HTTP2FrameType(rawValue: 0x06)
    public static let goAway = HTTP2FrameType(rawValue: 0x07)
    public static let windowUpdate = HTTP2FrameType(rawValue: 0x08)
    public static let continuation = HTTP2FrameType(rawValue: 0x09)
    /// Other services for an origin (RFC 7838).
    public static let alternativeService = HTTP2FrameType(rawValue: 0x0A)
    /// The origins of a connection (RFC 8336).
    public static let origin = HTTP2FrameType(rawValue: 0x0C)
    /// A new priority for a stream (RFC 9218).
    public static let priorityUpdate = HTTP2FrameType(rawValue: 0x10)
}

/// Common HTTP/2 frame flags (RFC 9113 §6).
public struct HTTP2FrameFlags: OptionSet, Sendable, Hashable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    /// `END_STREAM` (DATA, HEADERS) or `ACK` (SETTINGS, PING).
    public static let endStream = HTTP2FrameFlags(rawValue: 0x01)
    /// `ACK` (SETTINGS, PING).
    public static let ack = HTTP2FrameFlags(rawValue: 0x01)
    /// `END_HEADERS` (HEADERS, PUSH_PROMISE, CONTINUATION).
    public static let endHeaders = HTTP2FrameFlags(rawValue: 0x04)
    /// `PADDED` (DATA, HEADERS, PUSH_PROMISE).
    public static let padded = HTTP2FrameFlags(rawValue: 0x08)
    /// `PRIORITY` (HEADERS).
    public static let priority = HTTP2FrameFlags(rawValue: 0x20)
}

/// The 9-byte HTTP/2 frame header (RFC 9113 §4.1).
public struct HTTP2FrameHeader: Sendable, Equatable {
    /// 24-bit payload length (not including the 9-byte frame header).
    public let length: Int
    /// Frame type.
    public let type: HTTP2FrameType
    /// Frame flags.
    public let flags: HTTP2FrameFlags
    /// 31-bit stream identifier (`0` for connection-level frames).
    public let streamID: UInt32

    public init(length: Int, type: HTTP2FrameType, flags: HTTP2FrameFlags, streamID: UInt32) {
        self.length = length
        self.type = type
        self.flags = flags
        self.streamID = streamID & 0x7FFF_FFFF
    }
}

/// A framed HTTP/2 frame with raw payload and convenience accessors for
/// unpadded data and HPACK field-block fragments.
public struct HTTP2Frame: Sendable, Equatable {
    public let header: HTTP2FrameHeader
    /// Raw frame payload (length == `header.length`).
    public let payload: Data

    public init(header: HTTP2FrameHeader, payload: Data) {
        self.header = header
        self.payload = payload
    }

    /// Unpadded payload bytes for `DATA` frames (or `nil` if padding is invalid
    /// or the frame is not `DATA`).
    public var dataPayload: Data? {
        guard header.type == .data else { return nil }
        return unpaddedSlice(leadingFixedBytes: 0)
    }

    /// The HPACK field-block fragment for `HEADERS`, `PUSH_PROMISE`, or
    /// `CONTINUATION` frames (with padding, optional priority fields, and
    /// promised stream ID stripped), or `nil` if malformed or another frame type.
    public var headerBlockFragment: Data? {
        switch header.type {
        case .headers:
            let priorityBytes = header.flags.contains(.priority) ? 5 : 0
            return unpaddedSlice(leadingFixedBytes: priorityBytes)
        case .pushPromise:
            return unpaddedSlice(leadingFixedBytes: 4)
        case .continuation:
            return payload
        default:
            return nil
        }
    }

    /// For `PUSH_PROMISE` frames, the 31-bit promised stream ID.
    public var promisedStreamID: UInt32? {
        guard header.type == .pushPromise else { return nil }
        let offset = header.flags.contains(.padded) ? 1 : 0
        guard payload.count >= offset + 4 else { return nil }
        let base = payload.startIndex + offset
        let raw =
            UInt32(payload[base]) << 24 | UInt32(payload[base + 1]) << 16
            | UInt32(payload[base + 2]) << 8 | UInt32(payload[base + 3])
        return raw & 0x7FFF_FFFF
    }

    private func unpaddedSlice(leadingFixedBytes: Int) -> Data? {
        let base = payload.startIndex
        if header.flags.contains(.padded) {
            guard !payload.isEmpty else { return nil }
            let padLength = Int(payload[base])
            let start = 1 + leadingFixedBytes
            guard start + padLength <= payload.count else { return nil }
            return payload[(base + start)..<(base + payload.count - padLength)]
        } else {
            guard leadingFixedBytes <= payload.count else { return nil }
            return payload[(base + leadingFixedBytes)..<(base + payload.count)]
        }
    }
}

/// Three-way outcome of framing one HTTP/2 frame from a byte stream.
public enum HTTP2FrameResult: Sendable, Equatable {
    /// Fewer bytes than the 9-byte header or declared frame payload.
    case incomplete
    /// Frame exceeds `maximumFrameSize` or violates RFC 9113 padding/length rules.
    case malformed
    /// A complete frame; `consumed` equals `9 + frame.header.length`.
    case frame(HTTP2Frame, consumed: Int)
}

/// Stateless HTTP/2 preface detector and binary frame parser (RFC 9113).
/// Connection-level stream state and `HPACKDynamicTable` lifetime are managed
/// by the caller.
public enum HTTP2Framer {
    /// Returns `true` when `data` starts with the 24-byte cleartext HTTP/2
    /// connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`).
    public static func looksLikeHTTP2Preface(_ data: Data) -> Bool {
        data.starts(with: HTTP2.connectionPreface)
    }

    /// Parses the 9-byte HTTP/2 frame header at the start of `data`, or returns
    /// `nil` if fewer than 9 bytes are available.
    public static func parseHeader(_ data: Data) -> HTTP2FrameHeader? {
        guard data.count >= 9 else { return nil }
        let b = data.startIndex
        let length = Int(data[b]) << 16 | Int(data[b + 1]) << 8 | Int(data[b + 2])
        let type = HTTP2FrameType(rawValue: data[b + 3])
        let flags = HTTP2FrameFlags(rawValue: data[b + 4])
        let streamID =
            (UInt32(data[b + 5]) << 24 | UInt32(data[b + 6]) << 16
                | UInt32(data[b + 7]) << 8 | UInt32(data[b + 8])) & 0x7FFF_FFFF
        return HTTP2FrameHeader(length: length, type: type, flags: flags, streamID: streamID)
    }

    /// Frames one HTTP/2 frame from the start of `data`.
    public static func parseFrame(
        _ data: Data,
        maximumFrameSize: Int = HTTP2.absoluteMaxFrameSize
    ) -> HTTP2FrameResult {
        guard let header = parseHeader(data) else { return .incomplete }
        guard header.length <= maximumFrameSize else { return .malformed }
        let total = 9 + header.length
        guard data.count >= total else { return .incomplete }
        let base = data.startIndex
        let payload = data[(base + 9)..<(base + total)]
        let frame = HTTP2Frame(header: header, payload: payload)

        // Validate padded frames eagerly so malformed padding is reported as `.malformed`.
        if header.flags.contains(.padded) {
            switch header.type {
            case .data:
                if frame.dataPayload == nil { return .malformed }
            case .headers, .pushPromise:
                if frame.headerBlockFragment == nil { return .malformed }
            default:
                break
            }
        }
        return .frame(frame, consumed: total)
    }
}

// MARK: - HPACK (RFC 7541)

/// Caller-owned HPACK dynamic header table (RFC 7541 §4).
///
/// Pass an instance via `inout` to ``HPACKDecoder/decode(_:dynamicTable:)``
/// across consecutive `HEADERS` / `PUSH_PROMISE` / `CONTINUATION` field blocks
/// in one HTTP/2 direction. Because it is a pure `Sendable` value type, callers
/// own all per-connection state.
public struct HPACKDynamicTable: Sendable, Equatable {
    /// RFC 7541 §4.1 fixed per-entry size overhead in octets.
    public static let entryOverhead = 32

    /// Current entries, newest first (index 0 corresponds to HPACK index 62).
    public var entries: [HTTPHeader] { storage[firstUsed...].reversed().compactMap { $0?.header } }

    struct Entry: Sendable, Equatable {
        let header: HTTPHeader
        /// The lengths on the wire. The `String`s can be longer: bytes that
        /// are not UTF-8 were replaced.
        let nameLength: Int
        let valueLength: Int

        /// The entry's size as defined by RFC 7541 §4.1.
        var size: Int { nameLength + valueLength + HPACKDynamicTable.entryOverhead }
    }

    /// The entries, oldest first, from `firstUsed` on. Entries are added at one
    /// end and evicted at the other, and nothing has to move for either.
    private var storage: [Entry?] = []
    private var firstUsed = 0
    /// Current total size in octets (RFC 7541 §4.1).
    public private(set) var currentSize: Int = 0
    /// Current active maximum size in octets (may be lowered by dynamic table
    /// size update instructions).
    public private(set) var maxSize: Int
    /// Protocol-negotiated hard upper bound (`SETTINGS_HEADER_TABLE_SIZE`).
    public var protocolMaxSize: Int
    /// How many entries the table has dropped.
    public private(set) var evictionCount = 0

    public init(maxSize: Int = 4096) {
        let clamped = max(0, maxSize)
        self.maxSize = clamped
        self.protocolMaxSize = clamped
    }

    /// Updates `maxSize` and evicts oldest entries as required by RFC 7541 §4.2.
    public mutating func setMaxSize(_ newSize: Int) {
        maxSize = max(0, newSize)
        evictToFit()
    }

    /// Inserts `header` at the front of the table (index 0), evicting oldest
    /// entries as necessary per RFC 7541 §4.4.
    public mutating func insert(_ header: HTTPHeader) {
        insert(Entry(header: header, nameLength: header.name.utf8.count, valueLength: header.value.utf8.count))
    }

    mutating func insert(_ entry: Entry) {
        while currentSize > 0, currentSize + entry.size > maxSize { evictOldest() }
        guard entry.size <= maxSize else { return }
        storage.append(entry)
        currentSize += entry.size
    }

    private mutating func evictToFit() {
        while currentSize > maxSize { evictOldest() }
    }

    private mutating func evictOldest() {
        guard let oldest = storage[firstUsed] else { return }
        currentSize -= oldest.size
        storage[firstUsed] = nil
        firstUsed += 1
        evictionCount += 1
        // Drop the unused part once it is the larger one.
        if firstUsed * 2 > storage.count {
            storage.removeFirst(firstUsed)
            firstUsed = 0
        }
    }

    /// The entry at `index`, counted from the newest.
    func entry(at index: Int) -> Entry? {
        index >= 0 && index < storage.count - firstUsed ? storage[storage.count - 1 - index] : nil
    }

    public static func == (lhs: HPACKDynamicTable, rhs: HPACKDynamicTable) -> Bool {
        lhs.maxSize == rhs.maxSize && lhs.protocolMaxSize == rhs.protocolMaxSize
            && lhs.storage[lhs.firstUsed...] == rhs.storage[rhs.firstUsed...]
    }
}

/// Stateless RFC 7541 HPACK header-block decoder.
/// A header field and how the encoder wrote it (RFC 7541 section 6).
public struct HPACKField: Sendable, Equatable {
    public enum Coding: Sendable, Equatable {
        /// The whole field came from a table.
        case indexed
        /// A new value that enters the dynamic table.
        case incremental
        case withoutIndexing
        /// A secret that no proxy may add to a table.
        case neverIndexed
    }
    public let header: HTTPHeader
    public let coding: Coding
    /// The table entry of the field or of its name. Zero is a literal name, and 1 to 61 are the
    /// static table.
    public let index: Int
    public let isNameHuffman: Bool
    public let isValueHuffman: Bool

    public init(
        header: HTTPHeader, coding: Coding, index: Int, isNameHuffman: Bool = false, isValueHuffman: Bool = false
    ) {
        self.header = header
        self.coding = coding
        self.index = index
        self.isNameHuffman = isNameHuffman
        self.isValueHuffman = isValueHuffman
    }
}

/// A whole header block.
public struct HPACKBlock: Sendable, Equatable {
    public var fields: [HPACKField] = []
    /// New sizes of the dynamic table, which only begin a block.
    public var sizeUpdates: [Int] = []
    /// How many entries left the dynamic table.
    public var evictionCount = 0

    public init() {}

    public var headers: [HTTPHeader] { fields.map(\.header) }
    /// The first value of a field, such as `:status`. Names are in lower case here.
    public subscript(name: String) -> String? { fields.first { $0.header.name == name }?.header.value }
}

public enum HPACKDecoder {
    /// Decodes an HPACK header block using the caller's `dynamicTable`.
    public static func decode(
        _ block: Data,
        dynamicTable: inout HPACKDynamicTable,
        maximumHeaderCount: Int = 512
    ) throws -> [HTTPHeader] {
        try block.withUnsafeBytes { bytes in
            var headers: [HTTPHeader] = []
            headers.reserveCapacity(min(block.count, 16))
            try decode(bytes, dynamicTable: &dynamicTable, maximumHeaderCount: maximumHeaderCount) {
                headers.append($0.header)
            } onSizeUpdate: { _ in
            }
            return headers
        }
    }

    /// Decodes a header block and keeps how the encoder wrote each field.
    public static func decodeBlock(
        _ block: Data,
        dynamicTable: inout HPACKDynamicTable,
        maximumHeaderCount: Int = 512
    ) throws -> HPACKBlock {
        try block.withUnsafeBytes { bytes in
            var result = HPACKBlock()
            let evicted = dynamicTable.evictionCount
            try decode(bytes, dynamicTable: &dynamicTable, maximumHeaderCount: maximumHeaderCount) {
                result.fields.append($0)
            } onSizeUpdate: {
                result.sizeUpdates.append($0)
            }
            result.evictionCount = dynamicTable.evictionCount - evicted
            return result
        }
    }

    @inline(__always)
    private static func decode(
        _ block: UnsafeRawBufferPointer, dynamicTable: inout HPACKDynamicTable, maximumHeaderCount: Int,
        onField: (HPACKField) -> Void, onSizeUpdate: (Int) -> Void
    ) throws {
        var cursor = Cursor(block)
        var count = 0
        var allowSizeUpdate = true

        while !cursor.isAtEnd {
            let first = try cursor.peek()
            if (first & 0x80) != 0 {
                // §6.1 Indexed Header Field (1xxxxxxx)
                allowSizeUpdate = false
                let index = try cursor.readInteger(prefixBits: 7)
                guard index > 0, let header = lookup(index: index, dynamicTable: dynamicTable) else {
                    throw DecodingError.malformed("HPACK invalid indexed header \(index)")
                }
                onField(HPACKField(header: header, coding: .indexed, index: index))
                count += 1
            } else if (first & 0xC0) == 0x40 {
                // §6.2.1 Literal Header Field with Incremental Indexing (01xxxxxx)
                allowSizeUpdate = false
                let nameIndex = try cursor.readInteger(prefixBits: 6)
                let name = try resolveName(nameIndex: nameIndex, cursor: &cursor, dynamicTable: dynamicTable)
                let value = try cursor.readString()
                let header = HTTPHeader(name: name.text, value: value.text)
                dynamicTable.insert(.init(header: header, nameLength: name.length, valueLength: value.length))
                onField(
                    HPACKField(
                        header: header, coding: .incremental, index: nameIndex, isNameHuffman: name.isHuffman,
                        isValueHuffman: value.isHuffman))
                count += 1
            } else if (first & 0xE0) == 0x20 {
                // §6.3 Dynamic Table Size Update (001xxxxx)
                guard allowSizeUpdate else {
                    throw DecodingError.malformed("HPACK dynamic table size update after header field")
                }
                let newSize = try cursor.readInteger(prefixBits: 5)
                guard newSize <= dynamicTable.protocolMaxSize else {
                    throw DecodingError.malformed("HPACK table size update exceeds protocol maximum")
                }
                dynamicTable.setMaxSize(newSize)
                onSizeUpdate(newSize)
            } else {
                // §6.2.2 Without Indexing (0000xxxx) or §6.2.3 Never Indexed (0001xxxx)
                allowSizeUpdate = false
                let nameIndex = try cursor.readInteger(prefixBits: 4)
                let name = try resolveName(nameIndex: nameIndex, cursor: &cursor, dynamicTable: dynamicTable)
                let value = try cursor.readString()
                onField(
                    HPACKField(
                        header: HTTPHeader(name: name.text, value: value.text),
                        coding: first & 0x10 != 0 ? .neverIndexed : .withoutIndexing, index: nameIndex,
                        isNameHuffman: name.isHuffman, isValueHuffman: value.isHuffman))
                count += 1
            }
            if count > maximumHeaderCount {
                throw DecodingError.malformed("HPACK header count exceeded limit")
            }
        }
    }

    /// The name and its length on the wire.
    private static func resolveName(
        nameIndex: Int,
        cursor: inout Cursor,
        dynamicTable: HPACKDynamicTable
    ) throws -> (text: String, length: Int, isHuffman: Bool) {
        if nameIndex == 0 {
            return try cursor.readString()
        }
        if let entry = dynamicTable.entry(at: nameIndex - staticTable.count - 1) {
            return (entry.header.name, entry.nameLength, false)
        }
        guard let existing = lookup(index: nameIndex, dynamicTable: dynamicTable) else {
            throw DecodingError.malformed("HPACK invalid name index \(nameIndex)")
        }
        return (existing.name, existing.name.utf8.count, false)
    }

    private static func lookup(index: Int, dynamicTable: HPACKDynamicTable) -> HTTPHeader? {
        if index >= 1 && index <= staticTable.count { return staticTable[index - 1] }
        return dynamicTable.entry(at: index - staticTable.count - 1)?.header
    }

    /// Reads the integers and strings that HPACK and QPACK share.
    struct Cursor {
        let data: UnsafeRawBufferPointer
        var index = 0

        init(_ data: UnsafeRawBufferPointer) { self.data = data }

        var isAtEnd: Bool { index >= data.count }

        func peek() throws -> UInt8 {
            guard index < data.count else {
                throw DecodingError.insufficientBytes(needed: 1, available: 0)
            }
            return data[index]
        }

        mutating func readByte() throws -> UInt8 {
            let byte = try peek()
            index += 1
            return byte
        }

        /// RFC 7541 §5.1 variable-length prefix integer.
        mutating func readInteger(prefixBits: Int) throws -> Int {
            let mask = (1 << prefixBits) - 1
            let first = Int(try readByte()) & mask
            if first < mask { return first }

            var value = first
            var shift = 0
            while true {
                let byte = Int(try readByte())
                guard shift <= 28 else {
                    throw DecodingError.malformed("HPACK integer overflow")
                }
                let add = (byte & 0x7F) << shift
                let (sum, overflow) = value.addingReportingOverflow(add)
                if overflow {
                    throw DecodingError.malformed("HPACK integer overflow")
                }
                value = sum
                if (byte & 0x80) == 0 {
                    return value
                }
                shift += 7
            }
        }

        /// RFC 7541 §5.2 string literal (raw or Huffman-encoded), and its
        /// length without Huffman encoding.
        /// Reads things until the end or until one is incomplete. Returns the bytes of the whole ones.
        mutating func readWhole(_ next: (inout Cursor) throws -> Void) throws -> Int {
            while !isAtEnd {
                let start = index
                do {
                    try next(&self)
                } catch DecodingError.insufficientBytes {
                    index = start
                    break
                }
            }
            return index
        }

        /// The bit above the prefix marks Huffman codes.
        mutating func readString(prefixBits: Int = 7) throws -> (text: String, length: Int, isHuffman: Bool) {
            let first = try peek()
            let isHuffman = Int(first) & 1 << prefixBits != 0
            let length = try readInteger(prefixBits: prefixBits)
            guard length >= 0, length <= data.count - index else {
                throw DecodingError.insufficientBytes(needed: length, available: data.count - index)
            }
            let string = UnsafeRawBufferPointer(rebasing: data[index..<(index + length)])
            index += length
            guard isHuffman else { return (String(decoding: string, as: UTF8.self), length, false) }
            let text = try HPACKHuffman.decodeString(string)
            return (text.text, text.length, true)
        }
    }

    // RFC 7541 Appendix A: Static Table (indices 1..61).
    private static let staticTable: [HTTPHeader] = staticEntries.map { HTTPHeader(name: $0.0, value: $0.1) }

    private static let staticEntries: [(String, String)] = [
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", ""),
    ]
}

// MARK: - RFC 7541 Appendix B Huffman Decoder

/// Decoder for the canonical Huffman code of RFC 7541 Appendix B: codes of the
/// same length are consecutive numbers, and any longer code is greater than
/// they are when both are aligned to the left.
enum HPACKHuffman {
    private struct Tables: Sendable {
        /// What the next ``indexBits`` bits decode to: the symbol, and in the
        /// low four bits the length of its code. Zero if the code is longer.
        var short = [UInt16](repeating: 0, count: 1 << HPACKHuffman.indexBits)
        /// Symbols in the order of their codes.
        var symbols: [UInt16] = []
        /// The codes of each length, longer than ``indexBits``.
        var long: [LongCodes] = []

        struct LongCodes: Sendable {
            let length: Int
            /// The first code, and the first that is longer, aligned to the
            /// left of 32 bits.
            let first: UInt32
            var end: UInt64
            /// Where the symbol of the first code is in ``symbols``.
            let index: Int
        }
    }

    /// Enough for all letters and digits, and most punctuation.
    private static let indexBits = 9
    private static let endOfString: UInt16 = 256

    private static let tables: Tables = {
        var tables = Tables()
        let ordered = codes.enumerated().sorted { ($0.element.1, $0.element.0) < ($1.element.1, $1.element.0) }
        for (symbol, (code, length)) in ordered {
            let aligned = code << UInt32(32 - length)
            if length <= indexBits {
                let first = Int(aligned >> UInt32(32 - indexBits))
                for index in first..<(first + 1 << (indexBits - length)) {
                    tables.short[index] = UInt16(symbol) << 4 | UInt16(length)
                }
            } else {
                if tables.long.last?.length != length {
                    tables.long.append(
                        .init(length: length, first: aligned, end: 0, index: tables.symbols.count))
                }
                tables.long[tables.long.count - 1].end = UInt64(aligned) + 1 << UInt64(32 - length)
            }
            tables.symbols.append(UInt16(symbol))
        }
        return tables
    }()

    static func decode(_ input: Data) throws -> [UInt8] {
        try input.withUnsafeBytes { bytes in
            try [UInt8](unsafeUninitializedCapacity: maximumLength(of: bytes)) { output, count in
                count = try decode(bytes, into: output)
            }
        }
    }

    /// The decoded text, and how many bytes it was decoded from.
    static func decodeString(_ input: UnsafeRawBufferPointer) throws -> (text: String, length: Int) {
        try withUnsafeTemporaryAllocation(of: UInt8.self, capacity: maximumLength(of: input)) { output in
            let count = try decode(input, into: output)
            return (String(decoding: UnsafeBufferPointer(rebasing: output[..<count]), as: UTF8.self), count)
        }
    }

    /// The shortest codes have five bits.
    private static func maximumLength(of input: UnsafeRawBufferPointer) -> Int { input.count * 8 / 5 }

    private static func decode(
        _ input: UnsafeRawBufferPointer, into output: UnsafeMutableBufferPointer<UInt8>
    ) throws -> Int {
        let tables = self.tables
        return try tables.short.withUnsafeBufferPointer { short in
            var count = 0
            // The next bits, aligned to the left, with ones after the last.
            var bits: UInt64 = .max
            var available = 0
            var next = 0
            while true {
                while available <= 56, next < input.count {
                    let shift = UInt64(56 - available)
                    bits &= UInt64(input[next]) << shift | ~(0xFF << shift)
                    available += 8
                    next += 1
                }
                if available == 0 { return count }

                var (symbol, length) = (UInt16(0), 0)
                let entry = short[Int(bits >> UInt64(64 - indexBits))]
                if entry != 0 {
                    symbol = entry >> 4
                    length = Int(entry & 15)
                } else {
                    let code = UInt32(truncatingIfNeeded: bits >> 32)
                    guard let codes = tables.long.first(where: { UInt64(code) < $0.end }) else {
                        throw DecodingError.malformed("HPACK invalid Huffman code")
                    }
                    length = codes.length
                    symbol = tables.symbols[codes.index + Int((code - codes.first) >> UInt32(32 - length))]
                }
                guard length <= available else {
                    // RFC 7541 §5.2: what remains must be padding of at most
                    // seven bits, all ones.
                    guard available <= 7, bits == .max else {
                        throw DecodingError.malformed("HPACK invalid Huffman padding")
                    }
                    return count
                }
                guard symbol != endOfString else {
                    throw DecodingError.malformed("HPACK unexpected EOS symbol")
                }
                output[count] = UInt8(truncatingIfNeeded: symbol)
                count += 1
                bits = bits << UInt64(length) | (1 << UInt64(length) - 1)
                available -= length
            }
        }
    }

    // RFC 7541 Appendix B: (code, bitLength) for symbols 0..256 (256 = EOS).
    static let codes: [(UInt32, Int)] = [
        (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
        (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
        (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
        (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
        (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
        (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
        (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
        (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
        (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
        (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
        (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
        (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
        (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
        (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
        (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
        (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
        (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
        (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
        (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
        (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
        (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
        (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
        (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
        (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
        (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
        (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
        (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
        (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
        (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
        (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
        (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
        (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
        (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
        (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
        (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
        (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
        (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
        (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
        (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
        (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
        (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
        (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
        (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
        (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
        (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
        (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
        (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
        (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
        (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
        (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
        (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
        (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
        (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
        (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
        (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
        (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
        (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
        (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
        (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
        (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
        (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
        (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
        (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
        (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
        (0x3fffffff, 30),  // 256: EOS
    ]
}
