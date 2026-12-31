import Foundation

/// A command of SMTP with its parts (RFC 5321 §4.1).
public struct SMTPCommand: Sendable, Hashable {
    /// In capital letters.
    public let verb: String
    public let argument: String

    public init(verb: String, argument: String) {
        self.verb = verb.uppercased()
        self.argument = argument
    }

    /// The address in a MAIL or RCPT command. It is empty for a report that nobody shall answer.
    public var mailbox: String? { pieces?.mailbox }
    /// The parameters of a MAIL or RCPT command, with their names in capital letters. Those without a
    /// value have an empty one.
    public var parameters: [String: String] {
        var result: [String: String] = [:]
        for word in pieces?.rest.split(separator: " ") ?? [] {
            let pair = word.split(separator: "=", maxSplits: 1)
            result[pair[0].uppercased()] = pair.count > 1 ? String(pair[1]) : ""
        }
        return result
    }
    /// The size in a BDAT command, and whether it is the last part (RFC 3030).
    public var chunk: (size: Int, isLast: Bool)? {
        guard verb == "BDAT" else { return nil }
        let words = argument.split(separator: " ")
        guard let size = words.first.flatMap({ Int($0) }), size >= 0 else { return nil }
        return (size, words.count > 1 && words[1].uppercased() == "LAST")
    }

    private var pieces: (mailbox: String, rest: Substring)? {
        guard verb == "MAIL" || verb == "RCPT", let colon = argument.firstIndex(of: ":") else { return nil }
        let text = argument[argument.index(after: colon)...].drop { $0 == " " }
        guard text.first == "<" else {
            // Some programs leave the brackets out.
            let word = text.prefix { $0 != " " }
            return word.isEmpty ? nil : (String(word), text[word.endIndex...])
        }
        var isQuoted = false
        for index in text.indices {
            if text[index] == "\"" { isQuoted.toggle() }
            if text[index] == ">", !isQuoted {
                return (String(text[text.index(after: text.startIndex)..<index]), text[text.index(after: index)...])
            }
        }
        return nil
    }
}

/// A complete reply of SMTP (RFC 5321 §4.2).
public struct SMTPReply: Sendable, Hashable {
    public let code: Int
    /// The text of each line without the code.
    public let lines: [String]
    public var isError: Bool { code >= 400 }

    public init(code: Int, lines: [String]) {
        self.code = code
        self.lines = lines
    }

    /// Such as `5.1.1` (RFC 2034 and RFC 3463).
    public var enhancedCode: String? {
        guard let word = lines.last?.split(separator: " ").first else { return nil }
        let parts = word.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, ["2", "4", "5"].contains(parts[0]), Int(parts[0]) == code / 100,
            parts[1...].allSatisfy({ (1...3).contains($0.count) && $0.allSatisfy { $0.isASCII && $0.isNumber } })
        else { return nil }
        return String(word)
    }

    /// The extensions in the answer to EHLO, with their names in capital letters.
    public var extensions: [String: [String]] {
        var result: [String: [String]] = [:]
        for line in lines.dropFirst() {
            // Old servers write AUTH=LOGIN.
            let isOld = line.uppercased().hasPrefix("AUTH=")
            let text: String = isOld ? "AUTH \(line.dropFirst(5))" : line
            let words = text.split(separator: " ").map(String.init)
            guard let name = words.first else { continue }
            result[name.uppercased(), default: []] += words.dropFirst()
        }
        return result
    }
}

/// Follows both sides of an SMTP connection: commands and their replies, logins, and messages.
public struct SMTPConnection: Sendable {
    /// What a reply answers.
    public enum Subject: Sendable, Hashable {
        /// The first reply of a server.
        case connection
        case command(SMTPCommand)
        /// The end of a message after DATA.
        case message
        /// A reply that no command asked for.
        case none
    }
    /// A message that DATA or BDAT brought.
    public struct Message: Sendable, Equatable {
        public let content: Data
        /// The lines that got one more dot for the transfer.
        public let escapedLineCount: Int
        /// How many BDAT commands brought the message. Zero for DATA.
        public let chunkCount: Int
        public var entity: MIMEEntity { MIMEEntity(content) }
    }
    public enum Event: Sendable, Equatable {
        case command(SMTPCommand)
        case reply(SMTPReply, to: Subject)
        case message(Message)
        /// A login that the server accepted or refused.
        case login(SASLExchange, isAccepted: Bool)
        /// Everything after this is inside TLS. Give the bytes of the TLS records to a
        /// ``TLSSessionDecryptor``, and what it opens to this connection.
        case startTLS
        case unreadable(Data, fromServer: Bool)
    }
    /// What the client sends next.
    private enum Mode { case commands, waiting, login, text, chunk(Int, isLast: Bool) }

    private var buffers = [LineBuffer(), LineBuffer()]
    private var mode = Mode.commands
    private var waiting: [Subject] = [.connection]
    private var reply: [String] = []
    private var login: SASLExchange?
    private var chunks = Data()
    private var chunkCount = 0
    private let maximumMessageLength: Int
    /// Whether more bytes arrived than a message may have. The connection reads nothing after that.
    public private(set) var isOverflown = false

    public init(maximumMessageLength: Int = 1 << 27) { self.maximumMessageLength = maximumMessageLength }

    public mutating func receive(_ bytes: Data, fromServer: Bool) -> [Event] {
        guard !isOverflown else { return [] }
        buffers[fromServer ? 1 : 0].append(bytes)
        var events = [Event]()
        // What one side sent may let the other side go on.
        while readServer(&events) || readClient(&events) {}
        if buffers[0].count > maximumMessageLength || buffers[1].count > 1 << 20 { isOverflown = true }
        return events
    }

    private mutating func readClient(_ events: inout [Event]) -> Bool {
        switch mode {
        case .waiting: return false
        case .text:
            guard let text = buffers[0].text() else { return false }
            events.append(.message(Message(content: text.content, escapedLineCount: text.escapedLineCount, chunkCount: 0)))
            waiting.append(.message)
            mode = .commands
        case .chunk(let size, let isLast):
            guard let bytes = buffers[0].take(size) else { return false }
            chunks += bytes
            chunkCount += 1
            if isLast {
                events.append(.message(Message(content: chunks, escapedLineCount: 0, chunkCount: chunkCount)))
                (chunks, chunkCount) = (Data(), 0)
            }
            mode = .commands
        case .login:
            guard let line = buffers[0].line() else { return false }
            login?.add(String(decoding: line, as: UTF8.self), fromServer: false)
            mode = .waiting
        case .commands:
            guard let line = buffers[0].line() else { return false }
            let text = String(decoding: line, as: UTF8.self)
            let words = text.split(separator: " ", maxSplits: 1).map(String.init)
            guard let verb = words.first, verb.utf8.count <= 16, verb.utf8.allSatisfy({ 0x41...0x5A ~= $0 & 0xDF }) else {
                events.append(.unreadable(line, fromServer: false))
                return true
            }
            let command = SMTPCommand(
                verb: verb, argument: words.count > 1 ? words[1].trimmingCharacters(in: .whitespaces) : "")
            events.append(.command(command))
            waiting.append(.command(command))
            switch command.verb {
            case "DATA", "STARTTLS": mode = .waiting
            case "AUTH":
                login = SASLExchange(arguments: command.argument)
                mode = .waiting
            case "BDAT":
                if let (size, isLast) = command.chunk, size + chunks.count <= maximumMessageLength { mode = .chunk(size, isLast: isLast) }
            case "RSET", "EHLO", "HELO": (chunks, chunkCount) = (Data(), 0)
            default: break
            }
        }
        return true
    }

    private mutating func readServer(_ events: inout [Event]) -> Bool {
        guard let line = buffers[1].line() else { return false }
        let text = String(decoding: line, as: UTF8.self)
        let mark = text.dropFirst(3).first
        guard line.count >= 3, line.prefix(3).allSatisfy({ 0x30...0x39 ~= $0 }), let code = Int(text.prefix(3)),
            mark == nil || mark == " " || mark == "-"
        else {
            events.append(.unreadable(line, fromServer: true))
            return true
        }
        reply.append(String(text.dropFirst(4)))
        if mark == "-", reply.count < 1000 { return true }
        let complete = SMTPReply(code: code, lines: reply)
        reply = []
        let subject = waiting.first ?? .none
        // These replies ask for more, and another one follows.
        if case .command(let command) = subject, command.verb == "AUTH", code == 334 {
            events.append(.reply(complete, to: subject))
            login?.add(complete.lines[0], fromServer: true)
            mode = .login
            return true
        }
        if !waiting.isEmpty { waiting.removeFirst() }
        events.append(.reply(complete, to: subject))
        guard case .command(let command) = subject else { return true }
        switch command.verb {
        case "DATA": mode = code == 354 ? .text : .commands
        case "AUTH":
            if let login { events.append(.login(login, isAccepted: code < 300)) }
            login = nil
            mode = .commands
        case "STARTTLS":
            mode = .commands
            if code == 220 {
                events.append(.startTLS)
                waiting = []
                buffers = [LineBuffer(), LineBuffer()]
            }
        default: break
        }
        return true
    }
}
