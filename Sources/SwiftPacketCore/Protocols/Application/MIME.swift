import Foundation

/// The value of a header field with parameters, such as `text/plain; charset=utf-8` (RFC 2045 §5.1).
public struct MIMEValue: Sendable, Hashable {
    /// The part before the first semicolon, in lower case.
    public let value: String
    /// Names are in lower case. Parts and character sets of RFC 2231 are joined and decoded.
    public let parameters: [String: String]

    public init(_ text: String) {
        let parts = Self.split(text, at: ";")
        value = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
        var plain: [String: String] = [:]
        var pieces: [String: [Int: (text: String, isEncoded: Bool)]] = [:]
        for part in parts.dropFirst() {
            guard let equals = part.firstIndex(of: "=") else { continue }
            var name = part[..<equals].trimmingCharacters(in: .whitespaces).lowercased()
            let text = Self.unquoted(part[part.index(after: equals)...].trimmingCharacters(in: .whitespaces))
            guard name.contains("*") else {
                if plain[name] == nil { plain[name] = text }
                continue
            }
            // RFC 2231: name*, name*0 and name*0* are the forms.
            let isEncoded = name.hasSuffix("*")
            if isEncoded { name.removeLast() }
            let words = name.split(separator: "*", maxSplits: 1)
            guard let first = words.first else { continue }
            let number = words.count > 1 ? Int(words[1]) : 0
            guard let number, number >= 0, number < 1000 else { continue }
            pieces[String(first), default: [:]][number] = (text, isEncoded)
        }
        for (name, list) in pieces {
            var bytes = Data()
            var charset = "utf-8"
            for number in 0..<list.count {
                guard let (text, isEncoded) = list[number] else { break }
                guard isEncoded else { bytes += Data(text.utf8); continue }
                var rest = text[...]
                if number == 0 {
                    let marks = text.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
                    if marks.count == 3 {
                        if !marks[0].isEmpty { charset = marks[0].lowercased() }
                        rest = marks[2]
                    }
                }
                bytes += Self.percentDecoded(rest)
            }
            plain[name] = MIMEText.string(bytes, charset: charset)
        }
        parameters = plain
    }

    public subscript(name: String) -> String? { parameters[name.lowercased()] }

    /// Splits at `mark`, but not inside quoted text.
    static func split(_ text: String, at mark: Character) -> [String] {
        var parts = [""]
        var isQuoted = false
        var isEscaped = false
        for character in text {
            if isEscaped {
                isEscaped = false
            } else if character == "\\", isQuoted {
                isEscaped = true
            } else if character == "\"" {
                isQuoted.toggle()
            } else if character == mark, !isQuoted {
                parts.append("")
                continue
            }
            parts[parts.count - 1].append(character)
        }
        return parts
    }

    static func unquoted(_ text: String) -> String {
        guard text.count >= 2, text.first == "\"", text.last == "\"" else { return text }
        var result = ""
        var isEscaped = false
        for character in text.dropFirst().dropLast() {
            if character == "\\", !isEscaped { isEscaped = true; continue }
            isEscaped = false
            result.append(character)
        }
        return result
    }

    static func percentDecoded(_ text: Substring, plusIsSpace: Bool = false) -> Data {
        let bytes = Array(text.utf8)
        var result = Data(capacity: bytes.count)
        var index = 0
        while index < bytes.count {
            if bytes[index] == 0x25, index + 2 < bytes.count, let high = MIMEText.digit(bytes[index + 1]),
                let low = MIMEText.digit(bytes[index + 2]) {
                result.append(high << 4 | low)
                index += 3
            } else {
                result.append(plusIsSpace && bytes[index] == 0x2B ? 0x20 : bytes[index])
                index += 1
            }
        }
        return result
    }
}

/// The text encodings of mail.
public enum MIMEText {
    static func digit(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x41...0x46: return byte - 0x41 + 10
        case 0x61...0x66: return byte - 0x61 + 10
        default: return nil
        }
    }

    /// Reads quoted-printable text (RFC 2045 §6.7). Bytes that break the rules stay as they are.
    public static func quotedPrintable(_ data: Data) -> Data {
        let bytes = Array(data)
        var result = Data(capacity: bytes.count)
        var index = 0
        while index < bytes.count {
            guard bytes[index] == 0x3D else {
                result.append(bytes[index])
                index += 1
                continue
            }
            // Blanks may stand between the mark and the end of the line.
            var end = index + 1
            while end < bytes.count, bytes[end] == 0x20 || bytes[end] == 0x09 { end += 1 }
            if end == bytes.count {
                break
            } else if bytes[end] == 0x0A {
                index = end + 1
            } else if bytes[end] == 0x0D, end + 1 < bytes.count, bytes[end + 1] == 0x0A {
                index = end + 2
            } else if index + 2 < bytes.count, let high = digit(bytes[index + 1]), let low = digit(bytes[index + 2]) {
                result.append(high << 4 | low)
                index += 3
            } else {
                result.append(0x3D)
                index += 1
            }
        }
        return result
    }

    /// Reads base64 and skips line breaks and other foreign bytes (RFC 2045 §6.8).
    public static func base64(_ data: Data) -> Data {
        var decoder = Base64Decoder()
        var result = data.withUnsafeBytes { decoder.decode($0) }
        result += decoder.finish()
        return Data(result)
    }

    /// Reads base64 text that arrives in pieces. Foreign bytes are skipped.
    public struct Base64Decoder: Sendable {
        private var value: UInt32 = 0
        private var count = 0

        public init() {}

        /// The bytes that `text` completes.
        public mutating func decode(_ text: UnsafeRawBufferPointer) -> [UInt8] {
            [UInt8](unsafeUninitializedCapacity: (text.count + 3) / 4 * 3 + 3) { output, size in
                var (value, count, length) = (self.value, self.count, 0)
                MIMEText.digits.withUnsafeBufferPointer { digits in
                    for byte in text {
                        let digit = digits[Int(byte)]
                        if digit < 64 {
                            value = value << 6 | UInt32(digit)
                            count += 1
                            guard count == 4 else { continue }
                            output[length] = UInt8(truncatingIfNeeded: value >> 16)
                            output[length + 1] = UInt8(truncatingIfNeeded: value >> 8)
                            output[length + 2] = UInt8(truncatingIfNeeded: value)
                            length += 3
                            (value, count) = (0, 0)
                        } else if byte == 0x3D {
                            // A mark ends one group. Some programs write several texts one after the other.
                            for byte in Self.rest(value, count) {
                                output[length] = byte
                                length += 1
                            }
                            (value, count) = (0, 0)
                        }
                    }
                }
                (self.value, self.count, size) = (value, count, length)
            }
        }

        /// The bytes of a last group without its marks.
        public mutating func finish() -> [UInt8] {
            defer { (value, count) = (0, 0) }
            return Self.rest(value, count)
        }

        private static func rest(_ value: UInt32, _ count: Int) -> [UInt8] {
            switch count {
            case 2: return [UInt8(truncatingIfNeeded: value >> 4)]
            case 3: return [UInt8(truncatingIfNeeded: value >> 10), UInt8(truncatingIfNeeded: value >> 2)]
            default: return []
            }
        }
    }

    /// The value of every base64 digit, of both alphabets, and 255 for other bytes.
    private static let digits: [UInt8] = (0...255).map { (byte: UInt8) -> UInt8 in
        switch byte {
        case 0x41...0x5A: return byte - 0x41
        case 0x61...0x7A: return byte - 0x61 + 26
        case 0x30...0x39: return byte - 0x30 + 52
        case 0x2B, 0x2D: return 62
        case 0x2F, 0x5F: return 63
        default: return 255
        }
    }

    /// Reads the encoded words in the text of a header field (RFC 2047).
    public static func headerText(_ text: String) -> String {
        guard text.contains("=?") else { return text }
        var result = ""
        var rest = text[...]
        // Blanks between two encoded words do not count.
        var blanks: Substring?
        // A letter may be split over two words, so their bytes are read together.
        var (pending, charset) = (Data(), "")
        func flush() {
            if !pending.isEmpty { result += string(pending, charset: charset) }
            pending = Data()
        }
        while !rest.isEmpty {
            if rest.hasPrefix("=?"), let (bytes, set, end) = encodedWord(rest) {
                if set != charset { flush() }
                blanks = nil
                charset = set
                pending += bytes
                rest = rest[end...]
                let gap = rest.prefix { $0 == " " || $0 == "\t" }
                if !gap.isEmpty {
                    blanks = gap
                    rest = rest[gap.endIndex...]
                }
                continue
            }
            flush()
            if let blanks { result += blanks }
            blanks = nil
            result.append(rest.removeFirst())
        }
        flush()
        if let blanks { result += blanks }
        return result
    }

    private static func encodedWord(_ text: Substring) -> (Data, String, Substring.Index)? {
        let start = text.index(text.startIndex, offsetBy: 2)
        guard let first = text[start...].firstIndex(of: "?") else { return nil }
        let codeStart = text.index(after: first)
        guard let second = text[codeStart...].firstIndex(of: "?") else { return nil }
        let bodyStart = text.index(after: second)
        guard let third = text[bodyStart...].firstIndex(of: "?") else { return nil }
        let end = text.index(after: third)
        guard end < text.endIndex, text[end] == "=" else { return nil }
        let body = text[bodyStart..<third]
        guard !body.contains(" ") else { return nil }
        let bytes: Data
        switch text[codeStart..<second] {
        case "B", "b": bytes = base64(Data(body.utf8))
        case "Q", "q": bytes = quotedPrintable(Data(body.utf8.map { $0 == 0x5F ? 0x20 : $0 }))
        default: return nil
        }
        // RFC 2231 §5 lets a language follow the character set.
        let charset = text[start..<first].prefix { $0 != "*" }.lowercased()
        return (bytes, charset, text.index(after: end))
    }

    /// The text that `data` holds in a character set. Unknown sets are read as UTF-8, or else as Latin-1.
    public static func string(_ data: Data, charset: String?) -> String {
        let encoding: String.Encoding
        switch charset?.lowercased() {
        case "iso-8859-1", "latin1": encoding = .isoLatin1
        case "iso-8859-2": encoding = .isoLatin2
        case "windows-1252", "cp1252": encoding = .windowsCP1252
        case "windows-1251": encoding = .windowsCP1251
        case "windows-1250": encoding = .windowsCP1250
        case "utf-16": encoding = .utf16
        case "utf-16be": encoding = .utf16BigEndian
        case "utf-16le": encoding = .utf16LittleEndian
        case "shift_jis": encoding = .shiftJIS
        case "euc-jp": encoding = .japaneseEUC
        case "iso-2022-jp": encoding = .iso2022JP
        default: encoding = .utf8
        }
        return String(data: data, encoding: encoding) ?? String(data: data, encoding: .isoLatin1)
            ?? String(decoding: data, as: UTF8.self)
    }
}

/// An address in a header field of a message (RFC 5322 §3.4).
public struct MailAddress: Sendable, Hashable, CustomStringConvertible {
    /// The name beside the address, with encoded words read.
    public let name: String?
    /// The name of the group that the address is in.
    public let group: String?
    /// Such as `alice@example.com`.
    public let address: String

    public init(name: String?, group: String? = nil, address: String) {
        self.name = name
        self.group = group
        self.address = address
    }
    public var domain: String? { address.lastIndex(of: "@").map { String(address[address.index(after: $0)...]) } }
    public var description: String { name.map { "\($0) <\(address)>" } ?? address }

    /// Reads the addresses of a field, with names, groups and comments.
    public static func parseList(_ text: String) -> [MailAddress] {
        var result = [MailAddress]()
        var (words, inner, comment) = ("", "", "")
        var group: String?
        var (hasInner, isInner, isQuoted, isEscaped, depth) = (false, false, false, false, 0)
        func clean(_ text: String) -> String? {
            let text = MIMEText.headerText(MIMEValue.unquoted(text.trimmingCharacters(in: .whitespaces)))
            return text.isEmpty ? nil : text
        }
        func finish() {
            let plain = words.trimmingCharacters(in: .whitespaces)
            if hasInner {
                // A route may stand before the address.
                let address = inner.hasPrefix("@") ? inner.split(separator: ":", maxSplits: 1).last.map(String.init) ?? inner : inner
                result.append(
                    MailAddress(name: clean(plain) ?? clean(comment), group: group, address: address.trimmingCharacters(in: .whitespaces)))
            } else if !plain.isEmpty {
                result.append(MailAddress(name: clean(comment), group: group, address: plain))
            }
            (words, inner, comment, hasInner, isInner) = ("", "", "", false, false)
        }
        for character in text {
            if isEscaped {
                isEscaped = false
            } else if character == "\\", isQuoted || depth > 0 {
                isEscaped = true
            } else if depth > 0 {
                if character == "(" { depth += 1 }
                if character == ")" { depth -= 1 }
                if depth == 0 { continue }
            } else if character == "\"" {
                isQuoted.toggle()
            } else if !isQuoted {
                switch character {
                case "(": depth = 1; continue
                case "<": (hasInner, isInner) = (true, true); continue
                case ">": isInner = false; continue
                case "," where !isInner: finish(); continue
                case ":" where !isInner:
                    group = MIMEValue.unquoted(words.trimmingCharacters(in: .whitespaces))
                    words = ""
                    continue
                case ";" where group != nil:
                    finish()
                    group = nil
                    continue
                default: break
                }
            }
            if depth > 0 { comment.append(character) } else if isInner { inner.append(character) } else { words.append(character) }
        }
        finish()
        return result
    }
}

/// A message (RFC 5322), or one part of it (RFC 2045 to 2047).
public struct MIMEEntity: Sendable {
    public let headers: [HTTPHeader]
    /// The bytes after the header fields, as they were sent.
    public let encodedBody: Data
    /// All bytes, which signatures of this part cover.
    public let source: Data
    /// The parts of a `multipart` body.
    public let parts: [MIMEEntity]
    /// The message inside a `message/rfc822` body.
    public let enclosedMessage: [MIMEEntity]
    /// Whether the line that ends a `multipart` body is present.
    public let isComplete: Bool

    /// The first field called `name`, on one line and with its encoded words as they are.
    public func header(_ name: String) -> String? {
        headers.first { $0.name.equalsIgnoringASCIICase(name) }?.value
    }
    public func values(of name: String) -> [String] {
        headers.compactMap { $0.name.equalsIgnoringASCIICase(name) ? $0.value : nil }
    }

    /// Such as `text/plain`, also if the field is absent.
    public var contentType: MIMEValue { MIMEValue(header("Content-Type") ?? "text/plain; charset=us-ascii") }
    public var transferEncoding: String {
        header("Content-Transfer-Encoding")?.trimmingCharacters(in: .whitespaces).lowercased() ?? "7bit"
    }
    public var disposition: MIMEValue? { header("Content-Disposition").map(MIMEValue.init) }
    public var contentID: String? { header("Content-ID")?.trimmingCharacters(in: CharacterSet(charactersIn: " <>")) }
    /// The name of the file that this part holds.
    public var fileName: String? {
        (disposition?["filename"] ?? contentType["name"]).map(MIMEText.headerText)
    }
    public var isAttachment: Bool { disposition?.value == "attachment" }
    public var subject: String? { header("Subject").map(MIMEText.headerText) }
    public var messageID: String? { header("Message-ID")?.trimmingCharacters(in: CharacterSet(charactersIn: " <>")) }
    public func addresses(_ name: String) -> [MailAddress] { values(of: name).flatMap(MailAddress.parseList) }

    /// The body without its transfer encoding.
    public var body: Data {
        switch transferEncoding {
        case "base64": return MIMEText.base64(encodedBody)
        case "quoted-printable": return MIMEText.quotedPrintable(encodedBody)
        default: return encodedBody
        }
    }
    /// The body of a text part.
    public var text: String? {
        let type = contentType
        return type.value.hasPrefix("text/") ? MIMEText.string(body, charset: type["charset"]) : nil
    }
    /// This part and all parts in it, in order, with those of enclosed messages.
    public var allParts: [MIMEEntity] { [self] + (parts + enclosedMessage).flatMap(\.allParts) }

    /// The groups of fields in a delivery status or a disposition notification (RFC 3464, RFC 8098).
    public var reportFields: [[HTTPHeader]] {
        let type = contentType.value
        guard type == "message/delivery-status" || type == "message/disposition-notification"
            || type == "message/global-delivery-status" || type == "message/feedback-report"
        else { return [] }
        var (result, rest) = ([[HTTPHeader]](), body)
        while !rest.isEmpty, result.count < 1000 {
            let (fields, count) = Self.fields(rest)
            // The rest has no header fields.
            if count == 0 { break }
            if !fields.isEmpty { result.append(fields) }
            rest = rest.dropFirst(count)
        }
        return result
    }

    /// What signs this `multipart/signed` body: the first part, the signature and its type (RFC 1847).
    public var signature: (content: MIMEEntity, signature: MIMEEntity, kind: String)? {
        let type = contentType
        guard type.value == "multipart/signed", parts.count == 2 else { return nil }
        return (parts[0], parts[1], type["protocol"]?.lowercased() ?? parts[1].contentType.value)
    }

    public init(_ data: Data) { self.init(data, headers: nil, depth: 0) }

    /// A body whose header fields came another way, as in SIP and HTTP.
    public init(headers: [HTTPHeader], body: Data) { self.init(body, headers: headers, depth: 0) }

    private init(_ data: Data, headers known: [HTTPHeader]?, depth: Int) {
        let (fields, count) = known.map { ($0, 0) } ?? Self.fields(data)
        headers = fields
        source = data
        encodedBody = data.dropFirst(count)
        let type = MIMEValue(fields.first { $0.name.equalsIgnoringASCIICase("Content-Type") }?.value ?? "text/plain")
        var (parts, enclosed, isComplete) = ([MIMEEntity](), [MIMEEntity](), true)
        // The limit keeps nested parts from filling the stack.
        if depth < 16 {
            if type.value.hasPrefix("multipart/"), let boundary = type["boundary"], !boundary.isEmpty {
                let (pieces, ended) = Self.pieces(encodedBody, boundary)
                parts = pieces.map { MIMEEntity($0, headers: nil, depth: depth + 1) }
                isComplete = ended
            } else if type.value == "message/rfc822" || type.value == "message/global" {
                let encoding = fields.first { $0.name.equalsIgnoringASCIICase("Content-Transfer-Encoding") }?.value.lowercased()
                let inner = encoding == "base64" ? MIMEText.base64(encodedBody) : encodedBody
                enclosed = [MIMEEntity(inner, headers: nil, depth: depth + 1)]
            }
        }
        self.parts = parts
        enclosedMessage = enclosed
        self.isComplete = isComplete
    }

    /// Header fields up to an empty line, and the bytes that they take.
    static func fields(_ data: Data) -> (fields: [HTTPHeader], count: Int) {
        var (result, offset) = ([HTTPHeader](), data.startIndex)
        var lines = [(name: String, value: Data)]()
        while offset < data.endIndex {
            let feed = data[offset...].firstIndex(of: 0x0A) ?? data.endIndex
            let next = min(feed + 1, data.endIndex)
            var line = data[offset..<feed]
            if line.last == 0x0D { line.removeLast() }
            if line.isEmpty { offset = next; break }
            if line.first == 0x20 || line.first == 0x09 {
                if !lines.isEmpty { lines[lines.count - 1].value += line }
            } else if let colon = line.firstIndex(of: 0x3A), colon > line.startIndex {
                let name = String(decoding: line[..<colon], as: UTF8.self).trimmingCharacters(in: .whitespaces)
                guard !name.contains(" ") else { break }
                lines.append((name, Data(line[(colon + 1)...])))
            } else {
                // The body began without an empty line.
                break
            }
            offset = next
        }
        for (name, value) in lines {
            result.append(HTTPHeader(name: name, value: MIMEText.string(value, charset: nil).trimmingCharacters(in: .whitespaces)))
        }
        return (result, offset - data.startIndex)
    }

    /// The bytes between the lines that start with a boundary (RFC 2046 §5.1).
    private static func pieces(_ data: Data, _ boundary: String) -> ([Data], Bool) {
        let mark = Data("--\(boundary)".utf8)
        var (result, position) = ([Data](), data.startIndex)
        var start: Int?
        while let found = data[position...].range(of: mark) {
            position = found.upperBound
            let isLineStart = found.lowerBound == data.startIndex || data[found.lowerBound - 1] == 0x0A
            guard isLineStart else { continue }
            let isLast = data[position...].starts(with: [0x2D, 0x2D])
            let feed = data[position...].firstIndex(of: 0x0A)
            // Only blanks may follow the boundary.
            let rest = data[(position + (isLast ? 2 : 0))..<(feed ?? data.endIndex)]
            guard rest.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }) else { continue }
            if let start {
                // The line break before the boundary belongs to it.
                var end = found.lowerBound
                if end > start { end -= 1 }
                if end > start, data[end - 1] == 0x0D { end -= 1 }
                result.append(data[start..<end])
            }
            if isLast { return (result, true) }
            guard let feed, result.count < 10_000 else { return (result, false) }
            start = feed + 1
            position = feed + 1
        }
        if let start { result.append(data[start...]) }
        return (result, false)
    }
}

/// Text whose end is a line with one dot, where other lines that start with a dot get one more
/// (RFC 5321 §4.5.2, RFC 1939 §3).
public struct DotTerminatedText: Sendable, Equatable {
    /// The text without the added dots and the last line.
    public let content: Data
    /// The lines whose first dot was added.
    public let escapedLineCount: Int
    public let bytesConsumed: Int

    /// Returns nil if the last line has not arrived.
    public static func parse(_ data: Data) -> DotTerminatedText? {
        var progress = 0
        return parse(data, from: &progress)
    }

    /// `progress` holds how many bytes earlier calls have searched.
    static func parse(_ data: Data, from progress: inout Int) -> DotTerminatedText? {
        let start = max(0, progress - 4)
        let found: (content: Data, escaped: Int, next: Int)? = data.withUnsafeBytes { bytes in
            // Goes through the starts of lines, since only those matter.
            func nextLine(_ index: Int) -> Int? {
                index < bytes.count ? bytes.firstOffset(of: 0x0A, in: index..<bytes.count).map { $0 + 1 } : nil
            }
            var line = start == 0 ? 0 : nextLine(start - 1)
            while let index = line, index + 2 < bytes.count {
                if bytes[index] == 0x2E, bytes[index + 1] == 0x0D, bytes[index + 2] == 0x0A { break }
                line = nextLine(index)
            }
            guard let end = line, end + 2 < bytes.count else { return nil }

            var (content, escaped, kept) = (Data(), 0, 0)
            line = 0
            while let index = line, index < end {
                if bytes[index] == 0x2E {
                    escaped += 1
                    content += bytes[kept..<index]
                    kept = index + 1
                }
                line = nextLine(index)
            }
            content += bytes[kept..<end]
            return (content, escaped, end + 3)
        }
        progress = data.count
        guard let found else { return nil }
        progress = 0
        return DotTerminatedText(content: found.content, escapedLineCount: found.escaped, bytesConsumed: found.next)
    }
}

/// A component of a calendar or an address book: `BEGIN:VEVENT` and what follows (RFC 5545, RFC 6350).
public struct ContentLineComponent: Sendable, Hashable {
    public struct Property: Sendable, Hashable {
        /// In capital letters.
        public let name: String
        public let parameters: [String: String]
        public let value: String
    }
    /// Such as `VCALENDAR`, in capital letters.
    public let name: String
    public internal(set) var properties: [Property]
    public internal(set) var components: [ContentLineComponent]

    public subscript(name: String) -> String? { properties.first { $0.name == name }?.value }

    public static func parse(_ text: String) -> [ContentLineComponent] {
        var lines = [String]()
        for line in text.split(whereSeparator: \.isNewline) {
            if line.first == " " || line.first == "\t", !lines.isEmpty {
                lines[lines.count - 1] += line.dropFirst()
            } else {
                lines.append(String(line))
            }
        }
        var (result, open) = ([ContentLineComponent](), [ContentLineComponent]())
        for line in lines {
            let halves = MIMEValue.split(line, at: ":")
            guard halves.count > 1 else { continue }
            let value = String(line.dropFirst(halves[0].count + 1))
            let words = MIMEValue.split(halves[0], at: ";")
            let name = words[0].uppercased()
            if name == "BEGIN", open.count < 16 {
                open.append(ContentLineComponent(name: value.uppercased(), properties: [], components: []))
            } else if name == "END" {
                guard open.last?.name == value.uppercased(), let last = open.popLast() else { continue }
                if open.isEmpty { result.append(last) } else { open[open.count - 1].components.append(last) }
            } else if !open.isEmpty {
                var parameters: [String: String] = [:]
                for word in words.dropFirst() {
                    let pair = word.split(separator: "=", maxSplits: 1).map(String.init)
                    if pair.count == 2 { parameters[pair[0].uppercased()] = MIMEValue.unquoted(pair[1]) }
                }
                open[open.count - 1].properties.append(Property(name: name, parameters: parameters, value: value))
            }
        }
        return result
    }
}
