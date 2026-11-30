import Foundation

// MARK: - Redis RESP2 / RESP3 Stateless Framer (SP-37)

/// A parsed Redis Serialization Protocol (RESP2 / RESP3) value.
public enum RESPValue: Sendable, Equatable {
    case simpleString(String)
    case error(String)
    case integer(Int64)
    case bulkString(Data)
    case null
    case array([RESPValue])
    /// RESP3 boolean (`#t` / `#f`).
    case boolean(Bool)
    /// RESP3 double (`,<float>`).
    case double(Double)

    /// Convenience UTF-8 view for `.simpleString` or `.bulkString`.
    public var stringValue: String? {
        switch self {
        case let .simpleString(s): return s
        case let .bulkString(d): return String(decoding: d, as: UTF8.self)
        default: return nil
        }
    }

    /// Convenience command arguments when this value is an array of bulk/simple strings
    /// (standard Redis client command framing, e.g. `["GET", "mykey"]`).
    public var commandArguments: [String]? {
        guard case let .array(items) = self else { return nil }
        let args = items.compactMap(\.stringValue)
        return args.count == items.count ? args : nil
    }
}

/// Three-way outcome of framing one RESP2/RESP3 value from a byte stream.
public enum RESPParseResult: Sendable, Equatable {
    case incomplete
    case malformed
    case value(RESPValue, consumed: Int)
}

/// Stateless Redis RESP2/RESP3 framer with bounded recursion depth.
public enum RESPFramer {
    public static let defaultMaxDepth = 16
    public static let defaultMaxBulkLength = 16 * 1024 * 1024

    /// Parses one complete RESP2/RESP3 value from the start of `data`.
    public static func parse(
        _ data: Data,
        maxDepth: Int = defaultMaxDepth,
        maxBulkLength: Int = defaultMaxBulkLength
    ) -> RESPParseResult {
        parseNode(data, offset: 0, depth: 0, maxDepth: maxDepth, maxBulkLength: maxBulkLength)
    }

    private static func findCRLF(_ data: Data, from start: Int) -> Int? {
        let base = data.startIndex
        var i = start
        while i + 1 < data.count {
            if data[base + i] == 0x0D && data[base + i + 1] == 0x0A {
                return i
            }
            i += 1
        }
        return nil
    }

    private static func parseNode(
        _ data: Data,
        offset: Int,
        depth: Int,
        maxDepth: Int,
        maxBulkLength: Int
    ) -> RESPParseResult {
        guard depth <= maxDepth else { return .malformed }
        guard offset < data.count else { return .incomplete }
        let base = data.startIndex
        let prefix = data[base + offset]

        guard let crlf = findCRLF(data, from: offset + 1) else {
            return .incomplete
        }
        let lineSlice = data[(base + offset + 1)..<(base + crlf)]
        let nextOffset = crlf + 2

        switch prefix {
        case UInt8(ascii: "+"):
            return .value(.simpleString(String(decoding: lineSlice, as: UTF8.self)), consumed: nextOffset - offset)

        case UInt8(ascii: "-"):
            return .value(.error(String(decoding: lineSlice, as: UTF8.self)), consumed: nextOffset - offset)

        case UInt8(ascii: ":"):
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let n = Int64(text) else { return .malformed }
            return .value(.integer(n), consumed: nextOffset - offset)

        case UInt8(ascii: "_"):  // RESP3 Null `_\r\n`
            guard lineSlice.isEmpty else { return .malformed }
            return .value(.null, consumed: nextOffset - offset)

        case UInt8(ascii: "#"):  // RESP3 Boolean `#t\r\n` / `#f\r\n`
            let text = String(decoding: lineSlice, as: UTF8.self)
            if text == "t" { return .value(.boolean(true), consumed: nextOffset - offset) }
            if text == "f" { return .value(.boolean(false), consumed: nextOffset - offset) }
            return .malformed

        case UInt8(ascii: ","):  // RESP3 Double
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let d = Double(text) else { return .malformed }
            return .value(.double(d), consumed: nextOffset - offset)

        case UInt8(ascii: "$"):  // Bulk string
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let len = Int(text) else { return .malformed }
            if len == -1 { return .value(.null, consumed: nextOffset - offset) }
            guard len >= 0, len <= maxBulkLength else { return .malformed }
            let (endData, o1) = nextOffset.addingReportingOverflow(len)
            let (endWithCRLF, o2) = endData.addingReportingOverflow(2)
            if o1 || o2 { return .malformed }
            guard data.count >= endWithCRLF else { return .incomplete }
            guard data[base + endData] == 0x0D && data[base + endData + 1] == 0x0A else {
                return .malformed
            }
            let payload = Data(data[(base + nextOffset)..<(base + endData)])
            return .value(.bulkString(payload), consumed: endWithCRLF - offset)

        case UInt8(ascii: "*"):  // Array
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let count = Int(text) else { return .malformed }
            if count == -1 { return .value(.null, consumed: nextOffset - offset) }
            guard count >= 0, count <= 10_000 else { return .malformed }
            var elements: [RESPValue] = []
            elements.reserveCapacity(min(count, 64))
            var cursor = nextOffset
            for _ in 0..<count {
                switch parseNode(
                    data, offset: cursor, depth: depth + 1,
                    maxDepth: maxDepth, maxBulkLength: maxBulkLength)
                {
                case .incomplete: return .incomplete
                case .malformed: return .malformed
                case let .value(elem, consumed):
                    elements.append(elem)
                    cursor += consumed
                }
            }
            return .value(.array(elements), consumed: cursor - offset)

        default:
            return .malformed
        }
    }
}
