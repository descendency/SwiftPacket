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
    public private(set) var entries: [HTTPHeader] = []
    /// Current total size in octets (RFC 7541 §4.1).
    public private(set) var currentSize: Int = 0
    /// Current active maximum size in octets (may be lowered by dynamic table
    /// size update instructions).
    public private(set) var maxSize: Int
    /// Protocol-negotiated hard upper bound (`SETTINGS_HEADER_TABLE_SIZE`).
    public var protocolMaxSize: Int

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
        let entrySize = header.name.utf8.count + header.value.utf8.count + Self.entryOverhead
        if entrySize > maxSize {
            entries.removeAll(keepingCapacity: true)
            currentSize = 0
            return
        }
        while currentSize + entrySize > maxSize, let oldest = entries.popLast() {
            currentSize -= oldest.name.utf8.count + oldest.value.utf8.count + Self.entryOverhead
        }
        entries.insert(header, at: 0)
        currentSize += entrySize
    }

    private mutating func evictToFit() {
        while currentSize > maxSize, let oldest = entries.popLast() {
            currentSize -= oldest.name.utf8.count + oldest.value.utf8.count + Self.entryOverhead
        }
    }
}

/// Stateless RFC 7541 HPACK header-block decoder.
public enum HPACKDecoder {
    /// Decodes an HPACK header block using the caller's `dynamicTable`.
    public static func decode(
        _ block: Data,
        dynamicTable: inout HPACKDynamicTable,
        maximumHeaderCount: Int = 512
    ) throws -> [HTTPHeader] {
        var cursor = Cursor(block)
        var headers: [HTTPHeader] = []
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
                headers.append(header)
            } else if (first & 0xC0) == 0x40 {
                // §6.2.1 Literal Header Field with Incremental Indexing (01xxxxxx)
                allowSizeUpdate = false
                let nameIndex = try cursor.readInteger(prefixBits: 6)
                let name = try resolveName(nameIndex: nameIndex, cursor: &cursor, dynamicTable: dynamicTable)
                let value = try cursor.readString()
                let header = HTTPHeader(name: name, value: value)
                dynamicTable.insert(header)
                headers.append(header)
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
            } else {
                // §6.2.2 Without Indexing (0000xxxx) or §6.2.3 Never Indexed (0001xxxx)
                allowSizeUpdate = false
                let nameIndex = try cursor.readInteger(prefixBits: 4)
                let name = try resolveName(nameIndex: nameIndex, cursor: &cursor, dynamicTable: dynamicTable)
                let value = try cursor.readString()
                headers.append(HTTPHeader(name: name, value: value))
            }
            if headers.count > maximumHeaderCount {
                throw DecodingError.malformed("HPACK header count exceeded limit")
            }
        }
        return headers
    }

    private static func resolveName(
        nameIndex: Int,
        cursor: inout Cursor,
        dynamicTable: HPACKDynamicTable
    ) throws -> String {
        if nameIndex == 0 {
            return try cursor.readString()
        }
        guard let existing = lookup(index: nameIndex, dynamicTable: dynamicTable) else {
            throw DecodingError.malformed("HPACK invalid name index \(nameIndex)")
        }
        return existing.name
    }

    private static func lookup(index: Int, dynamicTable: HPACKDynamicTable) -> HTTPHeader? {
        if index >= 1 && index <= staticTable.count {
            let entry = staticTable[index - 1]
            return HTTPHeader(name: entry.0, value: entry.1)
        }
        let dynIdx = index - staticTable.count - 1
        guard dynIdx >= 0 && dynIdx < dynamicTable.entries.count else { return nil }
        return dynamicTable.entries[dynIdx]
    }

    private struct Cursor {
        let data: Data
        var index: Data.Index

        init(_ data: Data) {
            self.data = data
            self.index = data.startIndex
        }

        var isAtEnd: Bool { index >= data.endIndex }

        func peek() throws -> UInt8 {
            guard index < data.endIndex else {
                throw DecodingError.insufficientBytes(needed: 1, available: 0)
            }
            return data[index]
        }

        mutating func readByte() throws -> UInt8 {
            guard index < data.endIndex else {
                throw DecodingError.insufficientBytes(needed: 1, available: 0)
            }
            let b = data[index]
            index = data.index(after: index)
            return b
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

        /// RFC 7541 §5.2 string literal (raw or Huffman-encoded).
        mutating func readString() throws -> String {
            let first = try peek()
            let isHuffman = (first & 0x80) != 0
            let length = try readInteger(prefixBits: 7)
            guard length >= 0, length <= data.distance(from: index, to: data.endIndex) else {
                throw DecodingError.insufficientBytes(
                    needed: length,
                    available: data.distance(from: index, to: data.endIndex))
            }
            let end = data.index(index, offsetBy: length)
            let slice = data[index..<end]
            index = end
            if isHuffman {
                let decoded = try HPACKHuffman.decode(slice)
                return String(decoding: decoded, as: UTF8.self)
            } else {
                return String(decoding: slice, as: UTF8.self)
            }
        }
    }

    // RFC 7541 Appendix A: Static Table (indices 1..61).
    private static let staticTable: [(String, String)] = [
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

/// Canonical RFC 7541 Appendix B HPACK Huffman decoder built as a compact
/// static binary trie.
enum HPACKHuffman {
    private struct Node {
        var zero: Int32 = -1
        var one: Int32 = -1
        var symbol: Int16 = -1  // 0..255 = byte, 256 = EOS, -1 = internal
    }

    private static let trie: [Node] = {
        var nodes: [Node] = [Node()]
        for (sym, entry) in codes.enumerated() {
            let (code, bitLen) = entry
            var curr = 0
            for shift in stride(from: bitLen - 1, through: 0, by: -1) {
                let bit = (code >> shift) & 1
                if bit == 0 {
                    if nodes[curr].zero == -1 {
                        nodes[curr].zero = Int32(nodes.count)
                        nodes.append(Node())
                    }
                    curr = Int(nodes[curr].zero)
                } else {
                    if nodes[curr].one == -1 {
                        nodes[curr].one = Int32(nodes.count)
                        nodes.append(Node())
                    }
                    curr = Int(nodes[curr].one)
                }
            }
            nodes[curr].symbol = Int16(sym)
        }
        return nodes
    }()

    static func decode(_ input: Data) throws -> [UInt8] {
        var output: [UInt8] = []
        output.reserveCapacity(input.count * 2)
        var nodeIndex = 0
        var bitsInCurrent = 0
        var allOnesSoFar = true

        for byte in input {
            for shift in stride(from: 7, through: 0, by: -1) {
                let bit = (byte >> shift) & 1
                bitsInCurrent += 1
                if bit == 0 { allOnesSoFar = false }
                let next = bit == 0 ? trie[nodeIndex].zero : trie[nodeIndex].one
                guard next != -1 else {
                    throw DecodingError.malformed("HPACK invalid Huffman code")
                }
                nodeIndex = Int(next)
                let sym = trie[nodeIndex].symbol
                if sym >= 0 {
                    if sym == 256 {
                        throw DecodingError.malformed("HPACK unexpected EOS symbol")
                    }
                    output.append(UInt8(sym))
                    nodeIndex = 0
                    bitsInCurrent = 0
                    allOnesSoFar = true
                }
            }
        }
        // RFC 7541 §5.2: trailing padding must be at most 7 bits and all 1s (EOS prefix).
        if bitsInCurrent > 0 && (bitsInCurrent > 7 || !allOnesSoFar) {
            throw DecodingError.malformed("HPACK invalid Huffman padding")
        }
        return output
    }

    // RFC 7541 Appendix B: (code, bitLength) for symbols 0..256 (256 = EOS).
    private static let codes: [(UInt32, Int)] = [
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
