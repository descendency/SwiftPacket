import Foundation

/// One part of a command or a response of IMAP (RFC 9051 §4).
public indirect enum IMAPValue: Sendable, Equatable {
    /// A word, a number or a flag. Brackets and what they hold belong to it, as in `BODY[TEXT]<0>`.
    case atom(String)
    case quoted(String)
    case literal(IMAPLiteral)
    case list([IMAPValue])
    /// The atom NIL.
    case `nil`

    /// The text of an atom, a quoted string or a literal.
    public var text: String? {
        switch self {
        case .atom(let text), .quoted(let text): return text
        case .literal(let literal): return String(decoding: literal.bytes, as: UTF8.self)
        case .list, .nil: return nil
        }
    }
    public var bytes: Data? {
        if case .literal(let literal) = self { return literal.bytes }
        return text.map { Data($0.utf8) }
    }
    public var items: [IMAPValue]? { if case .list(let items) = self { return items } else { return nil } }
    public var number: UInt64? { text.flatMap(UInt64.init) }
    /// Every literal in this value.
    public var literals: [IMAPLiteral] {
        switch self {
        case .literal(let literal): return [literal]
        case .list(let items): return items.flatMap(\.literals)
        default: return []
        }
    }
}

/// Bytes whose number stands before them.
public struct IMAPLiteral: Sendable, Hashable {
    public let bytes: Data
    /// Whether the client waits for the server before it sends the bytes. False for servers.
    public let isSynchronizing: Bool
    /// Whether the bytes may hold zeros (`~{20}`, RFC 3516).
    public let isBinary: Bool
}

/// The text of one command or response, without the bytes of its literals.
struct IMAPLine: Sendable {
    var pieces: [(text: Data, literal: IMAPLiteral?)] = []

    /// The announcement at the end of a line: `{12}`, `{12+}` or `~{12}`.
    static func announcement(_ line: Data) -> (size: Int, isSynchronizing: Bool, isBinary: Bool, start: Int)? {
        guard line.last == 0x7D, let open = line.suffix(24).lastIndex(of: 0x7B) else { return nil }
        var digits = line[(open + 1)..<(line.endIndex - 1)]
        let isWaiting = digits.last != 0x2B
        if !isWaiting { digits.removeLast() }
        guard !digits.isEmpty, digits.allSatisfy({ 0x30...0x39 ~= $0 }), let size = Int(String(decoding: digits, as: UTF8.self))
        else { return nil }
        let isBinary = open > line.startIndex && line[open - 1] == 0x7E
        return (size, isWaiting, isBinary, isBinary ? open - 1 : open)
    }

    var values: [IMAPValue] {
        var reader = Reader(pieces: pieces)
        return reader.values(depth: 0, limit: 200_000)
    }

    private struct Reader {
        let pieces: [(text: Data, literal: IMAPLiteral?)]
        var piece = 0
        var offset = 0

        init(pieces: [(text: Data, literal: IMAPLiteral?)]) {
            self.pieces = pieces.map { (Data($0.text), $0.literal) }
        }

        private var next: UInt8? {
            guard piece < pieces.count, offset < pieces[piece].text.count else { return nil }
            return pieces[piece].text[offset]
        }

        /// Reads up to a closing parenthesis, which it removes, or the end.
        mutating func values(depth: Int, limit: Int) -> [IMAPValue] {
            var result = [IMAPValue]()
            while piece < pieces.count, result.count < limit {
                guard let byte = next else {
                    if let literal = pieces[piece].literal { result.append(.literal(literal)) }
                    piece += 1
                    offset = 0
                    continue
                }
                switch byte {
                case 0x20, 0x09: offset += 1
                case 0x29:
                    offset += 1
                    if depth > 0 { return result }
                case 0x28 where depth < 64:
                    offset += 1
                    result.append(.list(values(depth: depth + 1, limit: limit)))
                case 0x22: result.append(.quoted(quoted()))
                default:
                    let text = atom()
                    result.append(text.uppercased() == "NIL" ? .nil : .atom(text))
                }
            }
            return result
        }

        private mutating func quoted() -> String {
            offset += 1
            var bytes = Data()
            while let byte = next {
                offset += 1
                if byte == 0x22 { break }
                if byte == 0x5C, let escaped = next {
                    bytes.append(escaped)
                    offset += 1
                } else {
                    bytes.append(byte)
                }
            }
            return String(decoding: bytes, as: UTF8.self)
        }

        private mutating func atom() -> String {
            let start = offset
            var depth = 0
            while let byte = next {
                if byte == 0x5B { depth += 1 }
                if byte == 0x5D { depth -= 1 }
                if depth <= 0, byte == 0x20 || byte == 0x28 || byte == 0x29 || byte == 0x22 { break }
                offset += 1
            }
            // An opening parenthesis stays if the lists are too deep.
            if offset == start { offset += 1 }
            return String(decoding: pieces[piece].text[start..<offset], as: UTF8.self)
        }
    }
}

/// The addresses, times and identifiers of a message, as the server read them (RFC 9051 §7.5.2).
public struct IMAPEnvelope: Sendable, Equatable {
    public let date: String?
    /// With encoded words read.
    public let subject: String?
    public let from, sender, replyTo, to, cc, bcc: [MailAddress]
    public let inReplyTo: String?
    public let messageID: String?

    init?(_ value: IMAPValue) {
        guard let items = value.items, items.count >= 10 else { return nil }
        func addresses(_ index: Int) -> [MailAddress] {
            var group: String?
            var result = [MailAddress]()
            for item in items[index].items ?? [] {
                guard let parts = item.items, parts.count == 4 else { continue }
                // A group starts and ends with an address without a host.
                guard let host = parts[3].text else { group = parts[2].text; continue }
                result.append(MailAddress(
                    name: parts[0].text.map(MIMEText.headerText), group: group, address: "\(parts[2].text ?? "")@\(host)"))
            }
            return result
        }
        date = items[0].text
        subject = items[1].text.map(MIMEText.headerText)
        (from, sender, replyTo) = (addresses(2), addresses(3), addresses(4))
        (to, cc, bcc) = (addresses(5), addresses(6), addresses(7))
        inReplyTo = items[8].text
        messageID = items[9].text
    }
}

/// The form of a message without its bytes (RFC 9051 §7.5.2).
public struct IMAPBodyStructure: Sendable, Equatable {
    /// Such as `text/plain`, in lower case.
    public let type: String
    public let parameters: [String: String]
    public let contentID: String?
    public let description: String?
    public let encoding: String?
    public let size: Int?
    public let lineCount: Int?
    public let disposition: String?
    public let dispositionParameters: [String: String]
    public let parts: [IMAPBodyStructure]
    /// For a message inside the message.
    public let envelope: IMAPEnvelope?

    init?(_ value: IMAPValue, depth: Int = 0) {
        guard let items = value.items, let first = items.first, depth < 32 else { return nil }
        func pairs(_ value: IMAPValue?) -> [String: String] {
            let items = value?.items ?? []
            return stride(from: 0, to: items.count - 1, by: 2).reduce(into: [:]) {
                if let name = items[$1].text { $0[name.lowercased()] = items[$1 + 1].text ?? "" }
            }
        }
        func item(_ index: Int) -> IMAPValue? { index < items.count ? items[index] : nil }
        let extra: Int
        if first.items != nil {
            let parts = items.prefix { $0.items != nil }
            self.parts = parts.compactMap { IMAPBodyStructure($0, depth: depth + 1) }
            type = "multipart/\(item(parts.count)?.text?.lowercased() ?? "mixed")"
            parameters = pairs(item(parts.count + 1))
            (contentID, description, encoding, size, lineCount, envelope) = (nil, nil, nil, nil, nil, nil)
            extra = parts.count + 2
        } else {
            guard items.count >= 7, let kind = first.text, let subtype = items[1].text else { return nil }
            type = "\(kind)/\(subtype)".lowercased()
            parameters = pairs(items[2])
            contentID = items[3].text
            description = items[4].text
            encoding = items[5].text?.lowercased()
            size = items[6].number.map { Int(clamping: $0) }
            if type == "message/rfc822" || type == "message/global" {
                envelope = item(7).flatMap(IMAPEnvelope.init)
                parts = item(8).flatMap { IMAPBodyStructure($0, depth: depth + 1) }.map { [$0] } ?? []
                lineCount = item(9)?.number.map { Int(clamping: $0) }
                extra = 11
            } else {
                envelope = nil
                parts = []
                let isText = type.hasPrefix("text/")
                lineCount = isText ? item(7)?.number.map { Int(clamping: $0) } : nil
                extra = isText ? 9 : 8
            }
        }
        disposition = item(extra)?.items?.first?.text?.lowercased()
        dispositionParameters = pairs(item(extra)?.items?.dropFirst().first)
    }
}

/// What a server tells about one message (RFC 9051 §7.5.2).
public struct IMAPFetch: Sendable, Equatable {
    /// A part of the message.
    public struct Section: Sendable, Equatable {
        /// Such as `1.2`, `HEADER.FIELDS (FROM)` or an empty text for the whole message.
        public let specifier: String
        /// Where the bytes start, if the client asked for a part of them.
        public let origin: Int?
        /// Whether the server took the transfer encoding away (`BINARY`).
        public let isDecoded: Bool
        public let content: Data
        /// The whole message, or the message or part that the bytes are.
        public var entity: MIMEEntity? { specifier.isEmpty && origin == nil ? MIMEEntity(content) : nil }
    }
    public let number: UInt32
    public let uid: UInt32?
    public let flags: [String]?
    public let size: Int?
    public let internalDate: String?
    /// The number of the last change (RFC 7162).
    public let modificationSequence: UInt64?
    public let envelope: IMAPEnvelope?
    public let structure: IMAPBodyStructure?
    public let sections: [Section]
    /// All pairs, with the names in capital letters.
    public let attributes: [(name: String, value: IMAPValue)]

    public static func == (a: IMAPFetch, b: IMAPFetch) -> Bool {
        a.number == b.number && a.attributes.count == b.attributes.count
            && zip(a.attributes, b.attributes).allSatisfy { $0 == $1 }
    }

    init(number: UInt32, _ items: [IMAPValue]) {
        self.number = number
        let list: [(name: String, value: IMAPValue)] = stride(from: 0, to: items.count - 1, by: 2).compactMap { index in
            items[index].text.map { ($0.uppercased(), items[index + 1]) }
        }
        attributes = list
        func value(_ name: String) -> IMAPValue? { list.first { $0.name == name }?.value }
        uid = value("UID")?.number.flatMap(UInt32.init(exactly:))
        flags = value("FLAGS")?.items?.compactMap(\.text)
        size = value("RFC822.SIZE")?.number.map { Int(clamping: $0) }
        internalDate = value("INTERNALDATE")?.text
        modificationSequence = value("MODSEQ")?.items?.first?.number
        envelope = value("ENVELOPE").flatMap(IMAPEnvelope.init)
        structure = (value("BODYSTRUCTURE") ?? value("BODY")).flatMap { IMAPBodyStructure($0) }
        sections = list.compactMap { name, value in
            let isDecoded = name.hasPrefix("BINARY[")
            guard let content = value.bytes else { return nil }
            switch name {
            case "RFC822": return Section(specifier: "", origin: nil, isDecoded: false, content: content)
            case "RFC822.HEADER": return Section(specifier: "HEADER", origin: nil, isDecoded: false, content: content)
            case "RFC822.TEXT": return Section(specifier: "TEXT", origin: nil, isDecoded: false, content: content)
            default: break
            }
            guard isDecoded || name.hasPrefix("BODY["), let open = name.firstIndex(of: "["), let close = name.lastIndex(of: "]")
            else { return nil }
            let rest = name[name.index(after: close)...]
            let origin = rest.hasPrefix("<") ? Int(rest.dropFirst().prefix { $0.isNumber }) : nil
            return Section(
                specifier: String(name[name.index(after: open)..<close]), origin: origin, isDecoded: isDecoded, content: content)
        }
    }
}
