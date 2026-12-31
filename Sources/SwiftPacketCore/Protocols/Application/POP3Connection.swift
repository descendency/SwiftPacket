import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// A command of POP3 (RFC 1939).
public struct POP3Command: Sendable, Hashable {
    /// In capital letters.
    public let verb: String
    public let arguments: [String]

    /// Whether the answer goes on after its first line, if it is positive.
    var hasLongAnswer: Bool {
        switch verb {
        case "RETR", "TOP", "CAPA": return true
        case "LIST", "UIDL", "AUTH", "LANG": return arguments.isEmpty
        default: return false
        }
    }
}

/// The complete answer to a command of POP3.
public struct POP3Response: Sendable, Equatable {
    /// Nil for the greeting.
    public let command: POP3Command?
    public let isOK: Bool
    /// The text after the status, with the code.
    public let text: String
    /// What follows the first line.
    public let content: DotTerminatedText?

    /// Such as `IN-USE` (RFC 2449 §8).
    public var code: String? {
        guard text.hasPrefix("["), let end = text.firstIndex(of: "]") else { return nil }
        return text[text.index(after: text.startIndex)..<end].uppercased()
    }
    public var lines: [String] {
        content.map { String(decoding: $0.content, as: UTF8.self).split(whereSeparator: \.isNewline).map(String.init) } ?? []
    }
    /// The message that RETR brought, or its beginning from TOP.
    public var message: MIMEEntity? {
        guard let content, command?.verb == "RETR" || command?.verb == "TOP" else { return nil }
        return MIMEEntity(content.content)
    }
    /// The capabilities in the answer to CAPA, with their names in capital letters.
    public var capabilities: [String: [String]] {
        guard command?.verb == "CAPA" else { return [:] }
        return lines.reduce(into: [:]) {
            let words = $1.split(separator: " ").map(String.init)
            if let name = words.first { $0[name.uppercased()] = Array(words.dropFirst()) }
        }
    }
    /// The sizes that LIST gives, by the numbers of the messages.
    public var sizes: [Int: Int] {
        guard isOK, command?.verb == "LIST" else { return [:] }
        return entries.reduce(into: [:]) { if let size = Int($1.value) { $0[$1.number] = size } }
    }
    /// The lasting names that UIDL gives, by the numbers of the messages.
    public var identifiers: [Int: String] {
        guard isOK, command?.verb == "UIDL" else { return [:] }
        return entries.reduce(into: [:]) { $0[$1.number] = $1.value }
    }
    private var entries: [(number: Int, value: String)] {
        (content == nil ? [text] : lines).compactMap { line in
            let words = line.split(separator: " ")
            guard words.count >= 2, let number = Int(words[0]) else { return nil }
            return (number, String(words[1]))
        }
    }
    /// The number of messages and their size, from STAT.
    public var mailbox: (count: Int, size: Int)? {
        let words = text.split(separator: " ")
        guard isOK, command?.verb == "STAT", words.count >= 2, let count = Int(words[0]), let size = Int(words[1]) else { return nil }
        return (count, size)
    }
}

/// Follows both sides of a POP3 connection: commands and their answers, logins, and messages.
public struct POP3Connection: Sendable {
    public enum Event: Sendable, Equatable {
        case command(POP3Command)
        case response(POP3Response)
        /// A login with AUTH that the server accepted or refused.
        case login(SASLExchange, isAccepted: Bool)
        /// Everything after this is inside TLS. Give the bytes of the TLS records to a
        /// ``TLSSessionDecryptor``, and what it opens to this connection.
        case startTLS
        case unreadable(Data, fromServer: Bool)
    }
    private enum Mode { case commands, waiting, login }

    private var buffers = [LineBuffer(), LineBuffer()]
    private var mode = Mode.commands
    private var waiting: [POP3Command] = []
    private var hasGreeting = false
    /// The first line of an answer that has not ended.
    private var first: (command: POP3Command, text: String)?
    private var login: SASLExchange?
    private let maximumMessageLength: Int
    /// Whether more bytes arrived than a message may have. The connection reads nothing after that.
    public private(set) var isOverflown = false
    /// The text in the greeting that APOP needs.
    public private(set) var timestamp: String?

    public init(maximumMessageLength: Int = 1 << 27) { self.maximumMessageLength = maximumMessageLength }

    /// Whether the digest of an APOP command fits `password` (RFC 1939 §7).
    public func isAuthentic(_ command: POP3Command, password: String) -> Bool? {
        guard command.verb == "APOP", command.arguments.count == 2, let timestamp else { return nil }
        return LowercaseHex.string(digest: Insecure.MD5.hash(data: Data((timestamp + password).utf8))) == command.arguments[1].lowercased()
    }

    public mutating func receive(_ bytes: Data, fromServer: Bool) -> [Event] {
        guard !isOverflown else { return [] }
        buffers[fromServer ? 1 : 0].append(bytes)
        var events = [Event]()
        while readClient(&events) || readServer(&events) {}
        if buffers[0].count > 1 << 20 || buffers[1].count > maximumMessageLength { isOverflown = true }
        return events
    }

    private mutating func readClient(_ events: inout [Event]) -> Bool {
        guard mode != .waiting, let line = buffers[0].line() else { return false }
        let text = String(decoding: line, as: UTF8.self)
        if mode == .login {
            login?.add(text, fromServer: false)
            mode = .waiting
            return true
        }
        let words = text.split(separator: " ").map(String.init)
        guard let verb = words.first, (3...8).contains(verb.utf8.count),
            verb.utf8.allSatisfy({ 0x41...0x5A ~= $0 & 0xDF || 0x30...0x39 ~= $0 })
        else {
            events.append(.unreadable(line, fromServer: false))
            return true
        }
        // A password may hold blanks.
        let isPassword = verb.uppercased() == "PASS"
        let command = POP3Command(
            verb: verb.uppercased(), arguments: isPassword ? [String(text.dropFirst(5))] : Array(words.dropFirst()))
        events.append(.command(command))
        waiting.append(command)
        if command.verb == "STLS" { mode = .waiting }
        if command.verb == "AUTH", !command.arguments.isEmpty {
            login = SASLExchange(arguments: command.arguments.joined(separator: " "))
            mode = .waiting
        }
        return true
    }

    private mutating func readServer(_ events: inout [Event]) -> Bool {
        if let first {
            guard let text = buffers[1].text() else { return false }
            self.first = nil
            events.append(.response(POP3Response(command: first.command, isOK: true, text: first.text, content: text)))
            return true
        }
        // An answer may arrive before its command, if packets are out of order.
        if hasGreeting, waiting.isEmpty { return false }
        guard let line = buffers[1].line() else { return false }
        let text = String(decoding: line, as: UTF8.self)
        let isOK = text == "+OK" || text.hasPrefix("+OK ")
        if !isOK, text != "-ERR", !text.hasPrefix("-ERR ") {
            if login != nil, text == "+" || text.hasPrefix("+ ") {
                login?.add(String(text.dropFirst(2)), fromServer: true)
                mode = .login
            } else {
                events.append(.unreadable(line, fromServer: true))
            }
            return true
        }
        let rest = String(text.dropFirst(isOK ? 4 : 5))
        guard hasGreeting else {
            hasGreeting = true
            if let start = rest.firstIndex(of: "<"), let end = rest[start...].firstIndex(of: ">") { timestamp = String(rest[start...end]) }
            events.append(.response(POP3Response(command: nil, isOK: isOK, text: rest, content: nil)))
            return true
        }
        let command = waiting.removeFirst()
        if isOK, command.hasLongAnswer {
            first = (command, rest)
            return true
        }
        events.append(.response(POP3Response(command: command, isOK: isOK, text: rest, content: nil)))
        if command.verb == "AUTH" {
            if let login { events.append(.login(login, isAccepted: isOK)) }
            login = nil
            mode = .commands
        }
        if command.verb == "STLS" {
            mode = .commands
            if isOK {
                events.append(.startTLS)
                (waiting, buffers) = ([], [LineBuffer(), LineBuffer()])
            }
        }
        return true
    }
}
