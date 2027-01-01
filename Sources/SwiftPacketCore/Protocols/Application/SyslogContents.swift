import Foundation

/// The parts of a syslog message.
public struct SyslogContents: Sendable, Equatable {
    public enum Format: Sendable, Hashable {
        /// Version 1 of RFC 5424.
        case ietf
        /// The older form that RFC 3164 describes: a time, a host and a tag.
        case bsd
        /// Text without a header.
        case bare
    }
    public struct Time: Sendable, Hashable {
        /// Absent in most messages of the older form.
        public let year: Int?
        public let month: Int
        public let day: Int
        public let hour: Int
        public let minute: Int
        public let second: Int
        /// The digits after the point.
        public let fraction: String?
        /// Minutes east of UTC. Zero for `Z`, and absent if the message does not say.
        public let offset: Int?
    }
    /// Named values with a common subject, such as `timeQuality`.
    public struct Element: Sendable, Equatable {
        public let id: String
        /// A name may come more than once.
        public let parameters: [Parameter]
        public func values(_ name: String) -> [String] { parameters.filter { $0.name == name }.map(\.value) }
    }
    public struct Parameter: Sendable, Hashable {
        public let name: String
        public let value: String
    }

    /// A common format inside the text.
    public enum Body: Sendable, Equatable {
        case text
        /// Common Event Format of ArcSight.
        case cef(vendor: String, product: String, version: String, eventID: String, name: String, severity: String, fields: [Parameter])
        /// Log Event Extended Format of QRadar.
        case leef(vendor: String, product: String, version: String, eventID: String, fields: [Parameter])
        case json(JSONValue)
        case keyValues([Parameter])
        /// Such as `%ASA-6-302013`.
        case cisco(facility: String, severity: Int, mnemonic: String)
    }

    public let format: Format
    public let time: Time?
    public let hostName: String?
    /// The program, which the older form calls the tag.
    public let appName: String?
    public let processID: String?
    public let messageID: String?
    public let structuredData: [Element]
    /// `nil` if the message ends after its header.
    public let text: String?
    /// Whether a mark in front of the text says that it is UTF-8.
    public let isMarkedUTF8: Bool
    public let body: Body
}

extension Syslog {
    /// The parts of the message, read anew on each use.
    public var contents: SyslogContents {
        var rest = layerContents
        if priority != nil, let end = rest.firstIndex(of: 0x3e) { rest = rest[rest.index(after: end)...] }
        return SyslogContents.ietf(rest) ?? SyslogContents.bsd(rest)
            ?? SyslogContents(
                format: .bare, time: nil, hostName: nil, appName: nil, processID: nil, messageID: nil,
                structuredData: [], text: String(decoding: rest, as: UTF8.self), isMarkedUTF8: false,
                body: SyslogContents.body(rest))
    }
}

extension SyslogContents {
    private static let space: UInt8 = 0x20

    /// Takes the bytes up to the next space, which it passes.
    private static func word(_ rest: inout Data) -> String? {
        let word = rest.prefix { $0 != space }
        guard !word.isEmpty else { return nil }
        rest = rest[word.endIndex...].dropFirst()
        return String(decoding: word, as: UTF8.self)
    }

    // MARK: RFC 5424

    fileprivate static func ietf(_ bytes: Data) -> SyslogContents? {
        guard bytes.starts(with: [0x31, space]) else { return nil }
        var rest = bytes.dropFirst(2)
        guard let stamp = word(&rest), stamp == "-" || time(ietf: stamp) != nil, let host = word(&rest),
            let app = word(&rest), let process = word(&rest), let message = word(&rest)
        else { return nil }
        func value(_ text: String) -> String? { text == "-" ? nil : text }
        var elements: [Element] = []
        if rest.first == 0x2d {
            rest = rest.dropFirst()
        } else {
            while rest.first == 0x5b {
                guard let element = element(&rest) else { return nil }
                elements.append(element)
            }
            if elements.isEmpty { return nil }
        }
        let hasText = rest.first == space
        rest = rest.dropFirst()
        let isMarked = rest.starts(with: [0xef, 0xbb, 0xbf])
        if isMarked { rest = rest.dropFirst(3) }
        return SyslogContents(
            format: .ietf, time: time(ietf: stamp), hostName: value(host), appName: value(app),
            processID: value(process), messageID: value(message), structuredData: elements,
            text: hasText ? String(decoding: rest, as: UTF8.self) : nil, isMarkedUTF8: isMarked,
            body: hasText ? body(rest) : .text)
    }

    private static func element(_ rest: inout Data) -> Element? {
        rest = rest.dropFirst()
        let id = rest.prefix { $0 != space && $0 != 0x5d }
        rest = rest[id.endIndex...]
        var parameters: [Parameter] = []
        while rest.first == space {
            rest = rest.dropFirst()
            let name = rest.prefix { $0 != 0x3d }
            rest = rest[name.endIndex...]
            guard rest.starts(with: [0x3d, 0x22]) else { return nil }
            rest = rest.dropFirst(2)
            var value = Data()
            while let byte = rest.first, byte != 0x22 {
                rest = rest.dropFirst()
                // A backslash protects a quotation mark, a backslash and a bracket.
                if byte == 0x5c, let next = rest.first, [0x22, 0x5c, 0x5d].contains(next) {
                    value.append(next)
                    rest = rest.dropFirst()
                } else {
                    value.append(byte)
                }
            }
            guard rest.first == 0x22 else { return nil }
            rest = rest.dropFirst()
            parameters.append(
                Parameter(name: String(decoding: name, as: UTF8.self), value: String(decoding: value, as: UTF8.self)))
        }
        guard rest.first == 0x5d, !id.isEmpty else { return nil }
        rest = rest.dropFirst()
        return Element(id: String(decoding: id, as: UTF8.self), parameters: parameters)
    }

    private static func time(ietf text: String) -> Time? {
        let bytes = Array(text.utf8)
        guard bytes.count >= 20, bytes[4] == 0x2d, bytes[7] == 0x2d, bytes[10] == 0x54 else { return nil }
        func number(_ range: Range<Int>) -> Int? { Int(String(decoding: bytes[range], as: UTF8.self)) }
        guard let year = number(0..<4), let month = number(5..<7), let day = number(8..<10),
            let clock = clock(bytes[11..<19])
        else { return nil }
        var rest = bytes[19...]
        var fraction: String?
        if rest.first == 0x2e {
            let digits = rest.dropFirst().prefix { 0x30...0x39 ~= $0 }
            fraction = String(decoding: digits, as: UTF8.self)
            rest = rest[digits.endIndex...]
        }
        let zone = String(decoding: rest, as: UTF8.self)
        var offset = 0
        if zone != "Z" {
            let parts = zone.dropFirst().split(separator: ":").compactMap { Int($0) }
            guard zone.first == "+" || zone.first == "-", parts.count == 2 else { return nil }
            offset = (parts[0] * 60 + parts[1]) * (zone.first == "-" ? -1 : 1)
        }
        return Time(
            year: year, month: month, day: day, hour: clock.0, minute: clock.1, second: clock.2, fraction: fraction,
            offset: offset)
    }
    private static func clock(_ bytes: some Collection<UInt8>) -> (Int, Int, Int)? {
        let parts = String(decoding: bytes, as: UTF8.self).split(separator: ":").compactMap { Int($0) }
        guard bytes.count == 8, parts.count == 3, parts[0] < 24, parts[1] < 60, parts[2] <= 60 else { return nil }
        return (parts[0], parts[1], parts[2])
    }

    // MARK: RFC 3164

    private static let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    fileprivate static func bsd(_ bytes: Data) -> SyslogContents? {
        var rest = bytes
        guard let name = word(&rest), let month = months.firstIndex(of: name) else { return nil }
        // A day below ten has a space in front.
        if rest.first == space { rest = rest.dropFirst() }
        guard let day = word(&rest).flatMap({ Int($0) }), 1...31 ~= day, var item = word(&rest) else { return nil }
        var year: Int?
        if item.count == 4, let number = Int(item) {
            year = number
            guard let next = word(&rest) else { return nil }
            item = next
        }
        guard let clock = clock(Array(item.utf8.prefix(8))) else { return nil }
        let fraction = item.dropFirst(8).hasPrefix(".") ? String(item.dropFirst(9)) : nil
        let host = word(&rest)
        // The tag is a name, perhaps with a process in brackets, and ends at a colon or a space.
        let line = rest
        let tag = rest.prefix { $0 != space && $0 != 0x3a && $0 != 0x5b }
        rest = rest[tag.endIndex...]
        var process: String?
        if rest.first == 0x5b, let end = rest.firstIndex(of: 0x5d) {
            process = String(decoding: rest[rest.index(after: rest.startIndex)..<end], as: UTF8.self)
            rest = rest[rest.index(after: end)...]
        }
        if rest.first == 0x3a { rest = rest.dropFirst() }
        if rest.first == space { rest = rest.dropFirst() }
        let whole = body(line)
        return SyslogContents(
            format: .bsd,
            time: Time(
                year: year, month: month + 1, day: day, hour: clock.0, minute: clock.1, second: clock.2,
                fraction: fraction, offset: nil), hostName: host,
            appName: tag.isEmpty ? nil : String(decoding: tag, as: UTF8.self), processID: process, messageID: nil,
            structuredData: [], text: String(decoding: rest, as: UTF8.self), isMarkedUTF8: false,
            body: whole == .text ? body(rest) : whole)
    }

    // MARK: Text

    fileprivate static func body(_ bytes: Data) -> Body {
        if bytes.starts(with: Data("CEF:".utf8)) {
            let parts = split(String(decoding: bytes.dropFirst(4), as: UTF8.self), 7)
            guard parts.count >= 7 else { return .text }
            return .cef(
                vendor: parts[1], product: parts[2], version: parts[3], eventID: parts[4], name: parts[5],
                severity: parts[6], fields: parts.count > 7 ? fields(parts[7]) : [])
        }
        if bytes.starts(with: Data("LEEF:".utf8)) {
            let text = String(decoding: bytes.dropFirst(5), as: UTF8.self)
            let isSecond = text.hasPrefix("2.")
            let parts = split(text, isSecond ? 6 : 5)
            guard parts.count >= 5 else { return .text }
            // Version 2 may name another character than a tab, also by its number.
            var mark: Character = "\t"
            if isSecond, parts.count > 6 {
                let name = parts[5]
                if name.count == 1 { mark = Character(name) }
                if name.count > 1, let number = UInt32(name.drop { $0 == "x" || $0 == "0" }, radix: 16) {
                    mark = UnicodeScalar(number).map(Character.init) ?? mark
                }
            }
            let list = parts.last!.split(separator: mark).compactMap(pair)
            return .leef(
                vendor: parts[1], product: parts[2], version: parts[3], eventID: parts[4],
                fields: parts.count > 5 ? list : [])
        }
        if bytes.first == 0x7b, case .object(let members)? = JSONValue.parse(bytes) { return .json(.object(members)) }
        if bytes.first == 0x25 {
            let parts = String(decoding: bytes.dropFirst().prefix { $0 != 0x3a && $0 != space }, as: UTF8.self)
                .split(separator: "-")
            if parts.count >= 3, let level = Int(parts[parts.count - 2]), 0...7 ~= level {
                return .cisco(
                    facility: parts.dropLast(2).joined(separator: "-"), severity: level, mnemonic: String(parts.last!))
            }
        }
        // Most text does not start with a name and an equals sign.
        guard let mark = bytes.firstIndex(where: { $0 == 0x3d || $0 == space || $0 == 0x22 }), bytes[mark] == 0x3d,
            mark > bytes.startIndex
        else { return .text }
        let pairs = keyValues(String(decoding: bytes, as: UTF8.self))
        return pairs.count > 1 ? .keyValues(pairs) : .text
    }

    /// Splits at `|`, which a backslash protects, up to `limit` times.
    private static func split(_ text: String, _ limit: Int) -> [String] {
        var (parts, isEscaped) = ([""], false)
        for character in text {
            if parts.count > limit {
                parts[limit].append(character)
            } else if isEscaped {
                if character != "|" && character != "\\" { parts[parts.count - 1].append("\\") }
                parts[parts.count - 1].append(character)
                isEscaped = false
            } else if character == "\\" {
                isEscaped = true
            } else if character == "|" {
                parts.append("")
            } else {
                parts[parts.count - 1].append(character)
            }
        }
        return parts
    }
    private static func pair(_ text: Substring) -> Parameter? {
        text.firstIndex(of: "=").map { Parameter(name: String(text[..<$0]), value: String(text[text.index(after: $0)...])) }
    }
    /// The values of CEF may hold spaces, so a value ends where the next name begins.
    private static func fields(_ text: String) -> [Parameter] {
        var result: [Parameter] = []
        for word in text.split(separator: " ", omittingEmptySubsequences: false) {
            let mark = word.firstIndex(of: "=")
            if let mark, mark != word.startIndex, word[word.index(before: mark)] != "\\" {
                result.append(pair(word)!)
            } else if let last = result.popLast() {
                result.append(Parameter(name: last.name, value: last.value + " " + word))
            }
        }
        return result.map {
            Parameter(
                name: $0.name,
                value: $0.value.replacingOccurrences(of: "\\=", with: "=").replacingOccurrences(of: "\\\\", with: "\\"))
        }
    }
    /// Text that is names and values from start to end.
    private static func keyValues(_ text: String) -> [Parameter] {
        var (result, rest) = ([Parameter](), text[...])
        while !rest.isEmpty {
            let name = rest.prefix { $0 != "=" && $0 != " " && $0 != "\"" }
            rest = rest[name.endIndex...]
            guard !name.isEmpty, rest.first == "=" else { return [] }
            rest = rest.dropFirst()
            let value: Substring
            if rest.first == "\"" {
                rest = rest.dropFirst()
                guard let end = rest.firstIndex(of: "\"") else { return [] }
                value = rest[..<end]
                rest = rest[end...].dropFirst()
            } else {
                value = rest.prefix { $0 != " " }
                rest = rest[value.endIndex...]
            }
            result.append(Parameter(name: String(name), value: String(value)))
            guard rest.isEmpty || rest.first == " " else { return [] }
            rest = rest.drop { $0 == " " }
        }
        return result
    }
}
