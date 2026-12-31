import Foundation

// MARK: - Redis RESP2 / RESP3 Stateless Framer (SP-37)

/// A parsed Redis Serialization Protocol (RESP2 / RESP3) value.
public indirect enum RESPValue: Sendable, Equatable {
    /// How a missing value was written.
    public enum NullForm: Sendable, Hashable {
        /// `_` of RESP3.
        case null
        /// `$-1` of RESP2.
        case bulkString
        /// `*-1` of RESP2.
        case array
    }
    public struct Pair: Sendable, Equatable {
        public let key, value: RESPValue
        public init(key: RESPValue, value: RESPValue) { (self.key, self.value) = (key, value) }
    }

    case simpleString(String)
    case error(String)
    case integer(Int64)
    case bulkString(Data)
    case null(NullForm)
    case array([RESPValue])
    /// RESP3 boolean (`#t` / `#f`).
    case boolean(Bool)
    /// RESP3 double (`,<float>`).
    case double(Double)
    /// RESP3 number of any size, in decimal digits.
    case bigNumber(String)
    /// RESP3 error that may hold line breaks.
    case bulkError(String)
    /// RESP3 text with its format, such as `txt` or `mkd`.
    case verbatimString(format: String, text: String)
    case map([Pair])
    case set([RESPValue])
    /// RESP3 data that no command asked for, or a message of a channel.
    case push([RESPValue])
    /// RESP3 facts about the value after them.
    case attribute([Pair], RESPValue)

    /// Whether the value is missing, in any form.
    public var isNull: Bool { if case .null = self { return true } else { return false } }
    /// The text of an error in either form.
    public var errorMessage: String? {
        switch self {
        case .error(let text), .bulkError(let text): return text
        case .attribute(_, let value): return value.errorMessage
        default: return nil
        }
    }
    /// The first word of an error, such as `WRONGTYPE`.
    public var errorCode: String? { errorMessage.map { String($0.prefix { $0 != " " && $0 != "\n" }) } }

    /// The keys that the client has to forget. An empty list stands for all keys. Nil for other values.
    public var invalidatedKeys: [String]? {
        guard case .push(let items) = self, items.count == 2, items[0].stringValue == "invalidate" else { return nil }
        if case .array(let keys) = items[1] { return keys.compactMap(\.stringValue) }
        return items[1].isNull ? [] : nil
    }

    /// A message of a channel, as an array of RESP2 or a push of RESP3.
    public var publication: (channel: String, pattern: String?, payload: Data)? {
        let items: [RESPValue]
        switch self {
        case .array(let list), .push(let list): items = list
        default: return nil
        }
        guard let kind = items.first?.stringValue, case .bulkString(let payload)? = items.last else { return nil }
        switch (kind, items.count) {
        case ("message", 3), ("smessage", 3): return items[1].stringValue.map { ($0, nil, payload) }
        case ("pmessage", 4):
            guard let pattern = items[1].stringValue, let channel = items[2].stringValue else { return nil }
            return (channel, pattern, payload)
        default: return nil
        }
    }

    /// Convenience UTF-8 view for `.simpleString`, `.bulkString` or `.verbatimString`.
    public var stringValue: String? {
        switch self {
        case let .simpleString(s): return s
        case let .bulkString(d): return String(decoding: d, as: UTF8.self)
        case let .verbatimString(_, text): return text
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
            return .value(.null(.null), consumed: nextOffset - offset)

        case UInt8(ascii: "#"):  // RESP3 Boolean `#t\r\n` / `#f\r\n`
            let text = String(decoding: lineSlice, as: UTF8.self)
            if text == "t" { return .value(.boolean(true), consumed: nextOffset - offset) }
            if text == "f" { return .value(.boolean(false), consumed: nextOffset - offset) }
            return .malformed

        case UInt8(ascii: ","):  // RESP3 Double
            let text = String(decoding: lineSlice, as: UTF8.self)
            guard let d = Double(text) else { return .malformed }
            return .value(.double(d), consumed: nextOffset - offset)

        case UInt8(ascii: "("):  // RESP3 big number
            let digits = lineSlice.first == 0x2D || lineSlice.first == 0x2B ? lineSlice.dropFirst() : lineSlice
            guard !digits.isEmpty, digits.allSatisfy({ 0x30...0x39 ~= $0 }) else { return .malformed }
            return .value(.bigNumber(String(decoding: lineSlice, as: UTF8.self)), consumed: nextOffset - offset)

        case UInt8(ascii: "$"), UInt8(ascii: "!"), UInt8(ascii: "="):  // Bulk string, error or verbatim string
            let text = String(decoding: lineSlice, as: UTF8.self)
            if text == "?", prefix == UInt8(ascii: "$") {
                return parseStreamedString(data, offset: offset, from: nextOffset, maxBulkLength: maxBulkLength)
            }
            guard let len = Int(text) else { return .malformed }
            if len == -1, prefix == UInt8(ascii: "$") { return .value(.null(.bulkString), consumed: nextOffset - offset) }
            guard len >= 0, len <= maxBulkLength else { return .malformed }
            let (endData, o1) = nextOffset.addingReportingOverflow(len)
            let (endWithCRLF, o2) = endData.addingReportingOverflow(2)
            if o1 || o2 { return .malformed }
            guard data.count >= endWithCRLF else { return .incomplete }
            guard data[base + endData] == 0x0D && data[base + endData + 1] == 0x0A else {
                return .malformed
            }
            let payload = Data(data[(base + nextOffset)..<(base + endData)])
            let value: RESPValue
            switch prefix {
            case UInt8(ascii: "!"): value = .bulkError(String(decoding: payload, as: UTF8.self))
            case UInt8(ascii: "="):
                // Three letters and a colon stand before the text.
                guard payload.count >= 4, payload[3] == UInt8(ascii: ":") else { return .malformed }
                value = .verbatimString(
                    format: String(decoding: payload.prefix(3), as: UTF8.self), text: String(decoding: payload.dropFirst(4), as: UTF8.self))
            default: value = .bulkString(payload)
            }
            return .value(value, consumed: endWithCRLF - offset)

        case UInt8(ascii: "*"), UInt8(ascii: "~"), UInt8(ascii: ">"), UInt8(ascii: "%"), UInt8(ascii: "|"):
            let text = String(decoding: lineSlice, as: UTF8.self)
            let isPairs = prefix == UInt8(ascii: "%") || prefix == UInt8(ascii: "|")
            // A question mark says that a dot ends the list.
            let isStreamed = text == "?"
            guard let count = isStreamed ? 10_000 : Int(text) else { return .malformed }
            if count == -1, prefix == UInt8(ascii: "*") { return .value(.null(.array), consumed: nextOffset - offset) }
            guard count >= 0, count <= 10_000 else { return .malformed }
            var elements: [RESPValue] = []
            elements.reserveCapacity(min(count, 64))
            var cursor = nextOffset
            func next() -> RESPParseResult {
                let result = parseNode(
                    data, offset: cursor, depth: depth + 1, maxDepth: maxDepth, maxBulkLength: maxBulkLength)
                if case let .value(_, consumed) = result { cursor += consumed }
                return result
            }
            while isStreamed || elements.count < (isPairs ? count * 2 : count) {
                if isStreamed {
                    guard data.count >= cursor + 3 else { return .incomplete }
                    if data[base + cursor] == UInt8(ascii: ".") {
                        guard data[base + cursor + 1] == 0x0D, data[base + cursor + 2] == 0x0A else { return .malformed }
                        cursor += 3
                        break
                    }
                    guard elements.count < count else { return .malformed }
                }
                switch next() {
                case .incomplete: return .incomplete
                case .malformed: return .malformed
                case let .value(element, _): elements.append(element)
                }
            }
            guard !isPairs || elements.count % 2 == 0 else { return .malformed }
            func pairs() -> [RESPValue.Pair] {
                stride(from: 0, to: elements.count, by: 2).map { .init(key: elements[$0], value: elements[$0 + 1]) }
            }
            let value: RESPValue
            switch prefix {
            case UInt8(ascii: "~"): value = .set(elements)
            case UInt8(ascii: ">"): value = .push(elements)
            case UInt8(ascii: "%"): value = .map(pairs())
            case UInt8(ascii: "|"):
                switch next() {
                case .incomplete: return .incomplete
                case .malformed: return .malformed
                case let .value(described, _): value = .attribute(pairs(), described)
                }
            default: value = .array(elements)
            }
            return .value(value, consumed: cursor - offset)

        default:
            return .malformed
        }
    }

    /// A string whose parts have their own lengths, and end with an empty one.
    private static func parseStreamedString(_ data: Data, offset: Int, from start: Int, maxBulkLength: Int) -> RESPParseResult {
        var (cursor, result) = (start, Data())
        let base = data.startIndex
        while true {
            guard cursor < data.count, let crlf = findCRLF(data, from: cursor) else { return .incomplete }
            guard data[base + cursor] == UInt8(ascii: ";"),
                let count = Int(String(decoding: data[(base + cursor + 1)..<(base + crlf)], as: UTF8.self)), count >= 0,
                count <= maxBulkLength - result.count
            else { return .malformed }
            cursor = crlf + 2
            if count == 0 { return .value(.bulkString(result), consumed: cursor - offset) }
            guard data.count >= cursor + count + 2 else { return .incomplete }
            guard data[base + cursor + count] == 0x0D, data[base + cursor + count + 1] == 0x0A else { return .malformed }
            result += data[(base + cursor)..<(base + cursor + count)]
            cursor += count + 2
        }
    }

    /// Reads one command of a client, as an array of strings or as a line of words, which people type.
    /// `isInline` tells which.
    public static func parseCommand(
        _ data: Data, maxLineLength: Int = 64 * 1024, maxBulkLength: Int = defaultMaxBulkLength
    ) -> (result: RESPParseResult, isInline: Bool) {
        guard let first = data.first else { return (.incomplete, false) }
        if first == UInt8(ascii: "*") { return (parse(data, maxBulkLength: maxBulkLength), false) }
        guard let feed = data.prefix(maxLineLength).firstIndex(of: 0x0A) else {
            return (data.count < maxLineLength ? .incomplete : .malformed, true)
        }
        guard let words = words(data[..<feed]) else { return (.malformed, true) }
        return (.value(.array(words.map(RESPValue.bulkString)), consumed: feed + 1 - data.startIndex), true)
    }

    /// Splits a line at blanks. Quotes keep blanks, and `\x41` or `\n` stand for bytes inside double quotes.
    private static func words(_ line: Data) -> [Data]? {
        let bytes = Array(line)
        var (result, index) = ([Data](), 0)
        func isBlank(_ byte: UInt8) -> Bool { byte == 0x20 || (0x09...0x0D).contains(byte) }
        while true {
            while index < bytes.count, isBlank(bytes[index]) { index += 1 }
            if index == bytes.count { return result }
            var word = Data()
            while index < bytes.count, !isBlank(bytes[index]) {
                let quote = bytes[index]
                guard quote == 0x22 || quote == 0x27 else {
                    word.append(quote)
                    index += 1
                    continue
                }
                index += 1
                while index < bytes.count, bytes[index] != quote {
                    if bytes[index] == 0x5C, index + 1 < bytes.count, quote == 0x22 || bytes[index + 1] == 0x27 {
                        let next = bytes[index + 1]
                        if quote == 0x22, next == UInt8(ascii: "x"), index + 3 < bytes.count,
                            let high = MIMEText.digit(bytes[index + 2]), let low = MIMEText.digit(bytes[index + 3]) {
                            word.append(high << 4 | low)
                            index += 4
                            continue
                        }
                        let codes: [UInt8: UInt8] = [0x6E: 0x0A, 0x72: 0x0D, 0x74: 0x09, 0x62: 0x08, 0x61: 0x07]
                        word.append(quote == 0x22 ? codes[next] ?? next : next)
                        index += 2
                    } else {
                        word.append(bytes[index])
                        index += 1
                    }
                }
                guard index < bytes.count else { return nil }
                index += 1
            }
            result.append(word)
        }
    }
}
