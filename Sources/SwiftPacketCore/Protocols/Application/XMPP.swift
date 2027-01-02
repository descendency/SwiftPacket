import Foundation

// MARK: - XMPP (RFC 6120, TCP 5222 and 5269)

/// One piece of the XML of an XMPP stream.
///
/// XMPP sends one document for the whole connection, so there is no end to wait
/// for. This reads it tag by tag.
public enum XMPPToken: Sendable, Hashable {
    /// `name` has the prefix it has on the wire, such as `stream:features`.
    /// `isClosed` is for an element without contents: `<starttls/>`.
    case open(name: String, attributes: [String: String], isClosed: Bool)
    case close(name: String)
    /// Characters between tags, which may be a part of them.
    case text(String)
    /// A declaration, an instruction or a comment.
    case other

    public enum Reading: Sendable, Hashable {
        /// A token and the bytes it has.
        case token(XMPPToken, Int)
        /// More bytes are needed.
        case incomplete
        /// These bytes are not XML.
        case invalid
    }

    /// The attributes that are read of one tag.
    public static let maxAttributes = 64

    public static func read(_ data: Data) -> Reading {
        data.withUnsafeBytes { bytes in
            guard let first = bytes.first else { return .incomplete }
            guard first == UInt8(ascii: "<") else {
                let end = bytes.firstOffset(of: UInt8(ascii: "<"), in: 0..<bytes.count) ?? bytes.count
                return .token(.text(unescaped(bytes[..<end])), end)
            }
            guard bytes.count > 1 else { return .incomplete }
            switch bytes[1] {
            case UInt8(ascii: "?"): return skipped(bytes, from: 2, to: "?>")
            case UInt8(ascii: "!"):
                let comment = Array("<!--".utf8)
                let plain = Array("<![CDATA[".utf8)
                if bytes.starts(with: comment) { return skipped(bytes, from: 4, to: "-->") }
                if bytes.starts(with: plain) {
                    guard let end = offset(of: "]]>", in: bytes, from: plain.count) else { return .incomplete }
                    return .token(.text(String(decoding: bytes[plain.count..<end], as: UTF8.self)), end + 3)
                }
                // XMPP allows no other declaration.
                return comment.starts(with: bytes) || plain.starts(with: bytes) ? .incomplete : .invalid
            default: return tag(bytes)
            }
        }
    }

    private static func offset(of text: String, in bytes: UnsafeRawBufferPointer, from start: Int) -> Int? {
        let text = Array(text.utf8)
        var place = start
        while let found = bytes.firstOffset(of: text[0], in: min(place, bytes.count)..<bytes.count) {
            if bytes[found...].starts(with: text) { return found }
            place = found + 1
        }
        return nil
    }

    private static func skipped(_ bytes: UnsafeRawBufferPointer, from start: Int, to end: String) -> Reading {
        offset(of: end, in: bytes, from: start).map { .token(.other, $0 + end.utf8.count) } ?? .incomplete
    }

    private static func isSpace(_ byte: UInt8) -> Bool { byte == 0x20 || (0x09...0x0D).contains(byte) }

    private static func isName(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x30...0x3A, 0x41...0x5A, 0x61...0x7A, 0x2D, 0x2E, 0x5F, 0x80...: true
        default: false
        }
    }

    private static func tag(_ bytes: UnsafeRawBufferPointer) -> Reading {
        var place = 1
        let isEnd = bytes[1] == UInt8(ascii: "/")
        if isEnd { place = 2 }
        func name() -> String? {
            let start = place
            while place < bytes.count, isName(bytes[place]) { place += 1 }
            return place > start ? String(decoding: bytes[start..<place], as: UTF8.self) : nil
        }
        func skipSpaces() { while place < bytes.count, isSpace(bytes[place]) { place += 1 } }

        guard let element = name() else { return place < bytes.count ? .invalid : .incomplete }
        var attributes: [String: String] = [:]
        while true {
            skipSpaces()
            guard place < bytes.count else { return .incomplete }
            switch bytes[place] {
            case UInt8(ascii: ">"):
                let token: XMPPToken =
                    isEnd ? .close(name: element) : .open(name: element, attributes: attributes, isClosed: false)
                return .token(token, place + 1)
            case UInt8(ascii: "/"):
                guard place + 1 < bytes.count else { return .incomplete }
                guard !isEnd, bytes[place + 1] == UInt8(ascii: ">") else { return .invalid }
                return .token(.open(name: element, attributes: attributes, isClosed: true), place + 2)
            default:
                guard !isEnd, let attribute = name() else { return .invalid }
                skipSpaces()
                guard place < bytes.count else { return .incomplete }
                guard bytes[place] == UInt8(ascii: "=") else { return .invalid }
                place += 1
                skipSpaces()
                guard place < bytes.count else { return .incomplete }
                let quote = bytes[place]
                guard quote == UInt8(ascii: "'") || quote == UInt8(ascii: "\"") else { return .invalid }
                guard let end = bytes.firstOffset(of: quote, in: place + 1..<bytes.count) else { return .incomplete }
                if attributes.count < maxAttributes { attributes[attribute] = unescaped(bytes[place + 1..<end]) }
                place = end + 1
            }
        }
    }

    /// Replaces the five entities of XML, and numbers of characters.
    private static func unescaped(_ bytes: Slice<UnsafeRawBufferPointer>) -> String {
        let text = String(decoding: bytes, as: UTF8.self)
        guard bytes.contains(UInt8(ascii: "&")) else { return text }
        var (result, rest) = ("", text[...])
        while let start = rest.firstIndex(of: "&") {
            result += rest[..<start]
            rest = rest[start...]
            guard let end = rest.prefix(12).firstIndex(of: ";"),
                let character = entity(rest[rest.index(after: start)..<end])
            else {
                result.append("&")
                rest = rest.dropFirst()
                continue
            }
            result.append(character)
            rest = rest[rest.index(after: end)...]
        }
        return result + rest
    }

    private static func entity(_ name: Substring) -> Character? {
        switch name {
        case "lt": return "<"
        case "gt": return ">"
        case "amp": return "&"
        case "quot": return "\""
        case "apos": return "'"
        default:
            guard name.first == "#" else { return nil }
            let digits = name.dropFirst()
            let number = digits.first == "x" ? UInt32(digits.dropFirst(), radix: 16) : UInt32(digits)
            return number.flatMap(Unicode.Scalar.init).map(Character.init)
        }
    }
}
