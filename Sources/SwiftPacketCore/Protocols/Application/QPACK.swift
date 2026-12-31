import Foundation

/// A header field of HTTP/3 and how the encoder wrote it (RFC 9204 section 4.5).
public struct QPACKField: Sendable, Equatable {
    public enum Coding: Sendable, Equatable {
        /// The whole field came from a table.
        case indexed
        /// The same, for an entry that is newer than the base of the section.
        case indexedPostBase
        /// The name came from a table.
        case nameReference
        case nameReferencePostBase
        case literal
    }
    public let header: HTTPHeader
    public let coding: Coding
    /// Whether the reference is to the static table.
    public let isStatic: Bool
    /// A secret that no proxy may add to a table.
    public let isNeverIndexed: Bool
    public let isNameHuffman: Bool
    public let isValueHuffman: Bool

    public init(
        header: HTTPHeader, coding: Coding, isStatic: Bool = false, isNeverIndexed: Bool = false,
        isNameHuffman: Bool = false, isValueHuffman: Bool = false
    ) {
        self.header = header
        self.coding = coding
        self.isStatic = isStatic
        self.isNeverIndexed = isNeverIndexed
        self.isNameHuffman = isNameHuffman
        self.isValueHuffman = isValueHuffman
    }
}

/// A whole field section.
public struct QPACKSection: Sendable, Equatable {
    /// How many entries the dynamic table must have had. Zero means only static references.
    public let requiredInsertCount: Int
    public let base: Int
    public let fields: [QPACKField]

    public var headers: [HTTPHeader] { fields.map(\.header) }
    /// The first value of a field, such as `:status`.
    public subscript(name: String) -> String? { fields.first { $0.header.name == name }?.header.value }
}

/// What an encoder writes on its own stream (RFC 9204 section 4.3).
public enum QPACKEncoderInstruction: Sendable, Equatable {
    case setCapacity(Int)
    case insertWithNameReference(HTTPHeader, isStatic: Bool, isHuffman: Bool)
    case insertWithLiteralName(HTTPHeader, isNameHuffman: Bool, isValueHuffman: Bool)
    case duplicate(HTTPHeader)
}

/// What a decoder answers on its own stream (RFC 9204 section 4.4).
public enum QPACKDecoderInstruction: Sendable, Equatable {
    case sectionAcknowledgment(streamID: UInt64)
    case streamCancellation(streamID: UInt64)
    case insertCountIncrement(Int)

    /// Reads whole instructions and returns how many bytes they take.
    public static func parse(_ bytes: Data) throws -> (instructions: [QPACKDecoderInstruction], consumed: Int) {
        try bytes.withUnsafeBytes { bytes in
            var cursor = HPACKDecoder.Cursor(bytes)
            var result = [QPACKDecoderInstruction]()
            let consumed = try cursor.readWhole { cursor in
                let first = try cursor.peek()
                if first & 0x80 != 0 {
                    result.append(.sectionAcknowledgment(streamID: UInt64(try cursor.readInteger(prefixBits: 7))))
                } else if first & 0x40 != 0 {
                    result.append(.streamCancellation(streamID: UInt64(try cursor.readInteger(prefixBits: 6))))
                } else {
                    let count = try cursor.readInteger(prefixBits: 6)
                    guard count > 0 else { throw DecodingError.malformed("QPACK insert count increment of zero") }
                    result.append(.insertCountIncrement(count))
                }
            }
            return (result, consumed)
        }
    }
}

/// The table and the field sections of one HTTP/3 direction (RFC 9204).
public struct QPACKDecoder: Sendable {
    public enum SectionResult: Sendable, Equatable {
        case section(QPACKSection)
        /// The section needs entries that have not arrived yet.
        case blocked(requiredInsertCount: Int)
    }

    /// The largest table that the decoding side allows, from its SETTINGS_QPACK_MAX_TABLE_CAPACITY.
    public var maximumCapacity: Int
    public private(set) var capacity = 0
    /// How many entries the encoder has ever added.
    public var insertCount: Int { dropped + entries.count }
    private var entries: [HPACKDynamicTable.Entry] = []
    private var dropped = 0
    private var size = 0

    public init(maximumCapacity: Int = 0) { self.maximumCapacity = maximumCapacity }

    /// Reads whole instructions of the encoder stream and returns how many bytes they take.
    public mutating func receiveInstructions(
        _ bytes: Data
    ) throws -> (instructions: [QPACKEncoderInstruction], consumed: Int) {
        try bytes.withUnsafeBytes { bytes in
            var cursor = HPACKDecoder.Cursor(bytes)
            var result = [QPACKEncoderInstruction]()
            let consumed = try cursor.readWhole { cursor in
                let first = try cursor.peek()
                if first & 0x80 != 0 {
                    let isStatic = first & 0x40 != 0
                    let index = try cursor.readInteger(prefixBits: 6)
                    let value = try cursor.readString()
                    let name = isStatic ? try Self.fixed(index) : try entry(insertCount - 1 - index)
                    let header = HTTPHeader(name: name.header.name, value: value.text)
                    try insert(.init(header: header, nameLength: name.nameLength, valueLength: value.length))
                    result.append(.insertWithNameReference(header, isStatic: isStatic, isHuffman: value.isHuffman))
                } else if first & 0x40 != 0 {
                    let name = try cursor.readString(prefixBits: 5)
                    let value = try cursor.readString()
                    let header = HTTPHeader(name: name.text, value: value.text)
                    try insert(.init(header: header, nameLength: name.length, valueLength: value.length))
                    result.append(
                        .insertWithLiteralName(
                            header, isNameHuffman: name.isHuffman, isValueHuffman: value.isHuffman))
                } else if first & 0x20 != 0 {
                    let new = try cursor.readInteger(prefixBits: 5)
                    guard new <= maximumCapacity else {
                        throw DecodingError.malformed("QPACK capacity \(new) exceeds \(maximumCapacity)")
                    }
                    capacity = new
                    trim(to: new)
                    result.append(.setCapacity(new))
                } else {
                    let old = try entry(insertCount - 1 - (try cursor.readInteger(prefixBits: 5)))
                    try insert(old)
                    result.append(.duplicate(old.header))
                }
            }
            return (result, consumed)
        }
    }

    /// Reads a field section.
    public func decode(_ section: Data, maximumFieldCount: Int = 512) throws -> SectionResult {
        try section.withUnsafeBytes { bytes in
            var cursor = HPACKDecoder.Cursor(bytes)
            let required = try requiredInsertCount(try cursor.readInteger(prefixBits: 8))
            let isNegative = try cursor.peek() & 0x80 != 0
            let delta = try cursor.readInteger(prefixBits: 7)
            guard required <= insertCount else { return .blocked(requiredInsertCount: required) }
            let base = isNegative ? required - delta - 1 : required + delta
            guard base >= 0 else { throw DecodingError.malformed("QPACK base is negative") }

            var fields = [QPACKField]()
            while !cursor.isAtEnd {
                let first = try cursor.peek()
                let field: QPACKField
                if first & 0x80 != 0 {
                    let isStatic = first & 0x40 != 0
                    let index = try cursor.readInteger(prefixBits: 6)
                    let header = isStatic ? try Self.fixed(index).header : try entry(base - 1 - index).header
                    field = QPACKField(header: header, coding: .indexed, isStatic: isStatic)
                } else if first & 0x40 != 0 {
                    let isStatic = first & 0x10 != 0
                    let index = try cursor.readInteger(prefixBits: 4)
                    let name = isStatic ? try Self.fixed(index).header.name : try entry(base - 1 - index).header.name
                    let value = try cursor.readString()
                    field = QPACKField(
                        header: HTTPHeader(name: name, value: value.text), coding: .nameReference, isStatic: isStatic,
                        isNeverIndexed: first & 0x20 != 0, isValueHuffman: value.isHuffman)
                } else if first & 0x20 != 0 {
                    let name = try cursor.readString(prefixBits: 3)
                    let value = try cursor.readString()
                    field = QPACKField(
                        header: HTTPHeader(name: name.text, value: value.text), coding: .literal,
                        isNeverIndexed: first & 0x10 != 0, isNameHuffman: name.isHuffman,
                        isValueHuffman: value.isHuffman)
                } else if first & 0x10 != 0 {
                    let header = try entry(base + (try cursor.readInteger(prefixBits: 4))).header
                    field = QPACKField(header: header, coding: .indexedPostBase)
                } else {
                    let name = try entry(base + (try cursor.readInteger(prefixBits: 3))).header.name
                    let value = try cursor.readString()
                    field = QPACKField(
                        header: HTTPHeader(name: name, value: value.text), coding: .nameReferencePostBase,
                        isNeverIndexed: first & 8 != 0, isValueHuffman: value.isHuffman)
                }
                guard fields.count < maximumFieldCount else {
                    throw DecodingError.malformed("QPACK field count exceeded limit")
                }
                fields.append(field)
            }
            return .section(QPACKSection(requiredInsertCount: required, base: base, fields: fields))
        }
    }

    /// The count wraps at twice the number of entries that could fit (RFC 9204 section 4.5.1.1).
    private func requiredInsertCount(_ encoded: Int) throws -> Int {
        if encoded == 0 { return 0 }
        let most = maximumCapacity / 32
        guard encoded <= 2 * most else { throw DecodingError.malformed("QPACK required insert count") }
        let highest = insertCount + most
        var result = highest / (2 * most) * 2 * most + encoded - 1
        if result > highest {
            guard result > 2 * most else { throw DecodingError.malformed("QPACK required insert count") }
            result -= 2 * most
        }
        guard result > 0 else { throw DecodingError.malformed("QPACK required insert count") }
        return result
    }

    private func entry(_ index: Int) throws -> HPACKDynamicTable.Entry {
        guard entries.indices.contains(index - dropped) else {
            throw DecodingError.malformed("QPACK invalid dynamic index \(index)")
        }
        return entries[index - dropped]
    }

    private mutating func insert(_ entry: HPACKDynamicTable.Entry) throws {
        guard entry.size <= capacity else { throw DecodingError.malformed("QPACK entry exceeds the capacity") }
        trim(to: capacity - entry.size)
        entries.append(entry)
        size += entry.size
    }

    private mutating func trim(to limit: Int) {
        var count = 0
        while size > limit {
            size -= entries[count].size
            count += 1
        }
        entries.removeFirst(count)
        dropped += count
    }

    private static func fixed(_ index: Int) throws -> HPACKDynamicTable.Entry {
        guard staticTable.indices.contains(index) else {
            throw DecodingError.malformed("QPACK invalid static index \(index)")
        }
        let header = staticTable[index]
        return .init(header: header, nameLength: header.name.utf8.count, valueLength: header.value.utf8.count)
    }

    /// RFC 9204 Appendix A. The first entry has index 0.
    static let staticTable: [HTTPHeader] = staticEntries.map { HTTPHeader(name: $0.0, value: $0.1) }

    private static let staticEntries: [(String, String)] = [
        (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"),
        ("cookie", ""), ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""),
        ("last-modified", ""), ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""),
        (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"),
        (":method", "OPTIONS"), (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"),
        (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"), (":status", "503"),
        ("accept", "*/*"), ("accept", "application/dns- message"), ("accept-encoding", "gzip, deflate, br"),
        ("accept-ranges", "bytes"), ("access-control-allow-headers", "cache-control"),
        ("access-control-allow-headers", "content-type"), ("access-control-allow-origin", "*"),
        ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"), ("cache-control", "max-age=604800"),
        ("cache-control", "no-cache"), ("cache-control", "no-store"),
        ("cache-control", "public, max- age=31536000"), ("content-encoding", "br"), ("content-encoding", "gzip"),
        ("content-type", "application/dns- message"), ("content-type", "application/ javascript"),
        ("content-type", "application/json"), ("content-type", "application/x-www- form-urlencoded"),
        ("content-type", "image/gif"), ("content-type", "image/jpeg"), ("content-type", "image/png"),
        ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"), ("content-type", "text/plain"),
        ("content-type", "text/ plain;charset=utf-8"), ("range", "bytes=0-"),
        ("strict-transport-security", "max-age=31536000"),
        ("strict-transport-security", "max-age=31536000; includesubdomains"),
        ("strict-transport-security", "max-age=31536000; includesubdomains; preload"), ("vary", "accept-encoding"),
        ("vary", "origin"), ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"),
        (":status", "100"), (":status", "204"), (":status", "206"), (":status", "302"), (":status", "400"),
        (":status", "403"), (":status", "421"), (":status", "425"), (":status", "500"), ("accept-language", ""),
        ("access-control-allow-credentials", "FALSE"), ("access-control-allow-credentials", "TRUE"),
        ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
        ("access-control-allow-methods", "get, post, options"), ("access-control-allow-methods", "options"),
        ("access-control-expose-headers", "content-length"), ("access-control-request-headers", "content-type"),
        ("access-control-request-method", "get"), ("access-control-request-method", "post"), ("alt-svc", "clear"),
        ("authorization", ""),
        ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"), ("early-data", "1"),
        ("expect-ct", ""), ("forwarded", ""), ("if-range", ""), ("origin", ""), ("purpose", "prefetch"),
        ("server", ""), ("timing-allow-origin", "*"), ("upgrade-insecure-requests", "1"), ("user-agent", ""),
        ("x-forwarded-for", ""), ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
    ]
}
