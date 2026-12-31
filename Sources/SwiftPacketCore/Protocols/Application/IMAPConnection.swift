import Foundation

/// A command of IMAP with its arguments (RFC 9051 §6).
public struct IMAPCommand: Sendable, Equatable {
    public let tag: String
    /// In capital letters, and without `UID`, which ``isUID`` tells.
    public let name: String
    /// Whether the command names messages by their lasting numbers.
    public let isUID: Bool
    public let arguments: [IMAPValue]
    public var literals: [IMAPLiteral] { arguments.flatMap(\.literals) }

    init?(_ values: [IMAPValue]) {
        guard values.count >= 2, let tag = values[0].text, var name = values[1].text?.uppercased() else { return nil }
        var rest = values.dropFirst(2)
        isUID = name == "UID" && rest.first?.text != nil
        if isUID, let real = rest.popFirst()?.text { name = real.uppercased() }
        self.tag = tag
        self.name = name
        arguments = Array(rest)
    }
}

/// What a server says about a command, or about itself (RFC 9051 §7.1).
public struct IMAPStatus: Sendable, Equatable {
    public enum Condition: String, Sendable { case ok = "OK", no = "NO", bad = "BAD", bye = "BYE", preauth = "PREAUTH" }
    /// The part in brackets, such as `UIDNEXT 7`.
    public struct Code: Sendable, Equatable {
        /// In capital letters.
        public let name: String
        public let arguments: [IMAPValue]
    }
    public let condition: Condition
    public let code: Code?
    public let text: String
}

/// A response of an IMAP server.
public struct IMAPResponse: Sendable, Equatable {
    public enum Content: Sendable, Equatable {
        case status(IMAPStatus)
        /// All other data. `number` is the one before the name, as in `3 EXISTS`.
        case data(name: String, number: UInt32?, values: [IMAPValue])
    }
    /// The command that this response ends. Nil for the others, which begin with an asterisk.
    public let command: IMAPCommand?
    public let content: Content

    public var status: IMAPStatus? { if case .status(let status) = content { return status } else { return nil } }
    private func values(of name: String) -> [IMAPValue]? {
        if case .data(name, _, let values) = content { return values } else { return nil }
    }

    public var fetch: IMAPFetch? {
        guard case .data("FETCH", let number?, let values) = content, let items = values.first?.items else { return nil }
        return IMAPFetch(number: number, items)
    }
    /// Those of a CAPABILITY response or code, in capital letters.
    public var capabilities: [String]? {
        let values = values(of: "CAPABILITY") ?? (status?.code?.name == "CAPABILITY" ? status?.code?.arguments : nil)
        return values?.compactMap { $0.text?.uppercased() }
    }
    /// The extensions that the server turned on (RFC 5161).
    public var enabled: [String]? { values(of: "ENABLED")?.compactMap { $0.text?.uppercased() } }
    /// The numbers of a SEARCH or SORT response.
    public var matches: [UInt64]? { (values(of: "SEARCH") ?? values(of: "SORT"))?.compactMap(\.number) }
    /// The result of an extended search, such as `COUNT` and `ALL` (RFC 4731).
    public var searchResult: [String: IMAPValue]? {
        guard var values = values(of: "ESEARCH")?[...] else { return nil }
        if values.first?.items != nil { values.removeFirst() }
        if values.first?.text?.uppercased() == "UID" { values.removeFirst() }
        let items = Array(values)
        return stride(from: 0, to: items.count - 1, by: 2).reduce(into: [:]) {
            if let name = items[$1].text { $0[name.uppercased()] = items[$1 + 1] }
        }
    }
    /// A mailbox of a LIST or LSUB response.
    public var mailbox: (attributes: [String], delimiter: String?, name: String)? {
        guard let values = values(of: "LIST") ?? values(of: "LSUB"), values.count >= 3, let attributes = values[0].items,
            let name = values[2].text
        else { return nil }
        return (attributes.compactMap(\.text), values[1].text, name)
    }
    /// The numbers of a STATUS response, such as `UNSEEN`.
    public var mailboxStatus: (name: String, values: [String: UInt64])? {
        guard let values = values(of: "STATUS"), values.count >= 2, let name = values[0].text, let items = values[1].items
        else { return nil }
        return (name, stride(from: 0, to: items.count - 1, by: 2).reduce(into: [:]) {
            if let key = items[$1].text, let number = items[$1 + 1].number { $0[key.uppercased()] = number }
        })
    }
}

/// Follows both sides of an IMAP connection: commands and responses with their literals, logins, and
/// messages.
public struct IMAPConnection: Sendable {
    public enum Event: Sendable, Equatable {
        case command(IMAPCommand)
        case response(IMAPResponse)
        /// The server asks the client to go on.
        case continuation(String)
        /// A login with AUTHENTICATE that the server accepted or refused.
        case login(SASLExchange, isAccepted: Bool)
        /// The client ends IDLE.
        case idleEnded
        /// Everything after this is inside TLS. Give the bytes of the TLS records to a
        /// ``TLSSessionDecryptor``, and what it opens to this connection.
        case startTLS
        /// Everything after this is compressed (RFC 4978). The connection reads nothing more.
        case compressed
        case unreadable(Data, fromServer: Bool)
    }
    private enum Mode { case commands, waiting, login, idle, stopped }

    private var buffers = [LineBuffer(), LineBuffer()]
    /// The parts of a command or response whose end has not arrived.
    private var lines = [IMAPLine(), IMAPLine()]
    private var literals: [(size: Int, isSynchronizing: Bool, isBinary: Bool, text: Data)?] = [nil, nil]
    private var mode = Mode.commands
    /// The client has announced a literal and waits before it sends it.
    private var isLiteralHeld = false
    private var open: [IMAPCommand] = []
    private var login: SASLExchange?
    private let maximumLiteralLength: Int
    /// Whether more bytes arrived than a literal may have. The connection reads nothing after that.
    public private(set) var isOverflown = false

    public init(maximumLiteralLength: Int = 1 << 27) { self.maximumLiteralLength = maximumLiteralLength }

    public mutating func receive(_ bytes: Data, fromServer: Bool) -> [Event] {
        guard !isOverflown, mode != .stopped else { return [] }
        buffers[fromServer ? 1 : 0].append(bytes)
        var events = [Event]()
        while mode != .stopped, readClient(&events) || readServer(&events) {}
        if buffers.contains(where: { $0.count > maximumLiteralLength }) { isOverflown = true }
        return events
    }

    /// Reads one line, or the literal that a line announced. `isComplete` tells if the command or
    /// response has ended. Nil if bytes are missing.
    private mutating func read(_ side: Int) -> (line: IMAPLine, isComplete: Bool)? {
        if let literal = literals[side] {
            guard let bytes = buffers[side].take(literal.size) else { return nil }
            literals[side] = nil
            lines[side].pieces.append((literal.text, IMAPLiteral(
                bytes: bytes, isSynchronizing: side == 0 && literal.isSynchronizing, isBinary: literal.isBinary)))
            return (lines[side], false)
        }
        guard let line = buffers[side].line() else { return nil }
        if let (size, isSynchronizing, isBinary, start) = IMAPLine.announcement(line), lines[side].pieces.count < 10_000 {
            guard size <= maximumLiteralLength else { isOverflown = true; return nil }
            literals[side] = (size, isSynchronizing, isBinary, line[..<start])
            return (lines[side], false)
        }
        lines[side].pieces.append((line, nil))
        defer { lines[side] = IMAPLine() }
        return (lines[side], true)
    }

    private mutating func readClient(_ events: inout [Event]) -> Bool {
        if mode == .waiting || isLiteralHeld { return false }
        if mode == .login || mode == .idle {
            guard let line = buffers[0].line() else { return false }
            let text = String(decoding: line, as: UTF8.self)
            if mode == .login {
                login?.add(text, fromServer: false)
                mode = .waiting
            } else if text.uppercased() == "DONE" {
                events.append(.idleEnded)
                mode = .commands
            } else {
                events.append(.unreadable(line, fromServer: false))
            }
            return true
        }
        guard let (line, isComplete) = read(0) else { return false }
        if !isComplete {
            isLiteralHeld = literals[0]?.isSynchronizing == true
            return true
        }
        guard let command = IMAPCommand(line.values) else {
            events.append(.unreadable(line.pieces.reduce(Data()) { $0 + $1.text }, fromServer: false))
            return true
        }
        events.append(.command(command))
        open.append(command)
        switch command.name {
        case "AUTHENTICATE":
            login = SASLExchange(arguments: command.arguments.compactMap(\.text).joined(separator: " "))
            mode = .waiting
        case "STARTTLS", "IDLE", "COMPRESS": mode = .waiting
        default: break
        }
        return true
    }

    private mutating func readServer(_ events: inout [Event]) -> Bool {
        guard let (line, isComplete) = read(1) else { return false }
        guard isComplete else { return true }
        let text = line.pieces[0].text
        if text.first == 0x2B {
            let rest = String(decoding: text.dropFirst(text.dropFirst().first == 0x20 ? 2 : 1), as: UTF8.self)
            events.append(.continuation(rest))
            if isLiteralHeld {
                isLiteralHeld = false
            } else if mode == .waiting, login != nil {
                login?.add(rest, fromServer: true)
                mode = .login
            } else if mode == .waiting, open.last?.name == "IDLE" {
                mode = .idle
            }
            return true
        }
        let start = text.prefix { $0 != 0x20 }
        let tag = String(decoding: start, as: UTF8.self)
        let body = text.dropFirst(start.count + 1)
        let word = String(decoding: body.prefix { $0 != 0x20 }, as: UTF8.self).uppercased()
        let content: IMAPResponse.Content
        if let condition = IMAPStatus.Condition(rawValue: word) {
            content = .status(Self.status(condition, String(decoding: body.dropFirst(word.utf8.count + 1), as: UTF8.self)))
        } else {
            var rest = line
            rest.pieces[0].text = Data(body)
            var values = rest.values[...]
            let number = values.first?.number.flatMap(UInt32.init(exactly:))
            if number != nil { values.removeFirst() }
            guard tag == "*", let name = values.popFirst()?.text else {
                events.append(.unreadable(text, fromServer: true))
                return true
            }
            content = .data(name: name.uppercased(), number: number, values: Array(values))
        }
        if tag == "*" {
            events.append(.response(IMAPResponse(command: nil, content: content)))
            return true
        }
        guard case .status(let status) = content else { return true }
        if isLiteralHeld, let first = lines[0].pieces.first?.text ?? literals[0]?.text, first.starts(with: start + [0x20]) {
            // The server refused the literal, so the client does not send it.
            (literals[0], lines[0], isLiteralHeld) = (nil, IMAPLine(), false)
        }
        let index = open.firstIndex { $0.tag == tag }
        let command = index.map { open.remove(at: $0) }
        events.append(.response(IMAPResponse(
            command: command ?? IMAPCommand([.atom(tag), .atom("")]), content: content)))
        guard let command else { return true }
        switch command.name {
        case "AUTHENTICATE":
            if let login { events.append(.login(login, isAccepted: status.condition == .ok)) }
            login = nil
            mode = .commands
        case "IDLE": mode = .commands
        case "STARTTLS":
            mode = .commands
            if status.condition == .ok {
                events.append(.startTLS)
                (open, buffers) = ([], [LineBuffer(), LineBuffer()])
            }
        case "COMPRESS":
            mode = status.condition == .ok ? .stopped : .commands
            if mode == .stopped { events.append(.compressed) }
        default: break
        }
        return true
    }

    private static func status(_ condition: IMAPStatus.Condition, _ text: String) -> IMAPStatus {
        guard text.hasPrefix("["), let end = text.firstIndex(of: "]") else {
            return IMAPStatus(condition: condition, code: nil, text: text)
        }
        let inside = Data(text[text.index(after: text.startIndex)..<end].utf8)
        let values = IMAPLine(pieces: [(inside, nil)]).values
        let rest = text[text.index(after: end)...].drop { $0 == " " }
        return IMAPStatus(
            condition: condition, code: values.first?.text.map { .init(name: $0.uppercased(), arguments: Array(values.dropFirst())) },
            text: String(rest))
    }
}
