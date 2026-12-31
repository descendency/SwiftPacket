import Foundation

/// A command of FTP (RFC 959 §4.1).
public struct FTPCommand: Sendable, Hashable {
    /// In capital letters.
    public let verb: String
    public let argument: String
}

/// A complete reply of FTP (RFC 959 §4.2).
public struct FTPReply: Sendable, Hashable {
    public let code: Int
    /// The text of each line, without the code where it has one.
    public let lines: [String]
    public var isError: Bool { code >= 400 }
    /// Whether another reply to the same command follows.
    public var isPreliminary: Bool { code < 200 }

    /// The names of the extensions in the answer to FEAT, with what follows them (RFC 2389).
    public var features: [String: String] {
        lines.dropFirst().dropLast().reduce(into: [:]) {
            let words = $1.split(separator: " ", maxSplits: 1).map(String.init)
            if let name = words.first { $0[name.uppercased()] = words.count > 1 ? words[1] : "" }
        }
    }
}

/// A connection for a file or a list that both sides agreed on.
public struct FTPDataConnection: Sendable, Hashable {
    /// Nil if it is the one of the server, as after EPSV.
    public let address: String?
    /// The side that listens has this port.
    public let port: UInt16
    /// Whether the server listens.
    public let isPassive: Bool
    /// Whether EPSV or EPRT chose the port.
    public let isExtended: Bool
    /// Whether TLS protects the data.
    public let isProtected: Bool
    /// The command that uses the connection, such as `RETR`.
    public let command: FTPCommand
    /// Where the file starts, after REST.
    public let restartOffset: UInt64
    /// Whether the bytes are text or a file as it is.
    public let isBinary: Bool
}

/// Follows both sides of the control connection of FTP.
public struct FTPConnection: Sendable {
    public enum Event: Sendable, Hashable {
        case command(FTPCommand)
        /// A reply, and the command that it answers. Nil for the greeting.
        case reply(FTPReply, to: FTPCommand?)
        /// The server begins to use a data connection.
        case dataConnection(FTPDataConnection)
        /// Everything after this is inside TLS. Give the bytes of the TLS records to a
        /// ``TLSSessionDecryptor``, and what it opens to this connection.
        case startTLS
        case unreadable(Data, fromServer: Bool)
    }

    private var buffers = [LineBuffer(), LineBuffer()]
    private var isWaiting = false
    private var open: [FTPCommand] = []
    private var reply: (code: Int, lines: [String])?
    private var endpoint: (address: String?, port: UInt16, isPassive: Bool, isExtended: Bool)?
    private var isProtected = false
    private var restartOffset: UInt64 = 0
    private var isBinary = false
    /// The name of the user, once the client gave it.
    public private(set) var username: String?
    /// Whether more bytes arrived than a line may have. The connection reads nothing after that.
    public private(set) var isOverflown = false

    public init() {}

    public mutating func receive(_ bytes: Data, fromServer: Bool) -> [Event] {
        guard !isOverflown else { return [] }
        buffers[fromServer ? 1 : 0].append(bytes)
        var events = [Event]()
        while readClient(&events) || readServer(&events) {}
        if buffers.contains(where: { $0.count > 1 << 20 }) { isOverflown = true }
        return events
    }

    private mutating func readClient(_ events: inout [Event]) -> Bool {
        guard !isWaiting, var line = buffers[0].line() else { return false }
        // Signals of Telnet may stand before ABOR.
        while line.first.map({ $0 >= 0xF0 }) == true { line = line.dropFirst() }
        guard case let .command(verb, argument, _)? = FTPFramer.parse(line + [0x0D, 0x0A]) else {
            events.append(.unreadable(Data(line), fromServer: false))
            return true
        }
        let command = FTPCommand(verb: verb, argument: argument)
        events.append(.command(command))
        open.append(command)
        if verb == "AUTH" { isWaiting = true }
        return true
    }

    private mutating func readServer(_ events: inout [Event]) -> Bool {
        guard let line = buffers[1].line() else { return false }
        let text = String(decoding: line, as: UTF8.self)
        let code = line.count >= 3 && line.prefix(3).allSatisfy({ 0x30...0x39 ~= $0 }) ? Int(text.prefix(3)) : nil
        let mark = text.dropFirst(3).first
        if let known = reply {
            // Only the same code and a blank end the reply.
            let isLast = code == known.code && (mark == " " || mark == nil)
            let hasCode = code == known.code && (isLast || mark == "-")
            reply!.lines.append(hasCode ? String(text.dropFirst(4)) : text.trimmingCharacters(in: .whitespaces))
            if isLast || known.lines.count > 100_000 { finish(&events) }
            return true
        }
        guard let code, mark == nil || mark == " " || mark == "-" else {
            events.append(.unreadable(line, fromServer: true))
            return true
        }
        reply = (code, [String(text.dropFirst(4))])
        if mark != "-" { finish(&events) }
        return true
    }

    private mutating func finish(_ events: inout [Event]) {
        guard let (code, lines) = reply else { return }
        reply = nil
        let complete = FTPReply(code: code, lines: lines)
        let command = open.first
        if code >= 200, !open.isEmpty { open.removeFirst() }
        events.append(.reply(complete, to: command))
        guard let command else { return }
        let isDone = (200..<300).contains(code)
        switch command.verb {
        case "AUTH":
            isWaiting = false
            if code == 234 {
                events.append(.startTLS)
                (open, buffers) = ([], [LineBuffer(), LineBuffer()])
            }
        case "USER": if code < 400 { username = command.argument }
        case "REIN": if isDone { (username, isProtected, isBinary) = (nil, false, false) }
        case "PROT": if isDone { isProtected = command.argument.uppercased() == "P" }
        case "TYPE": if isDone { isBinary = ["I", "L"].contains(command.argument.prefix(1).uppercased()) }
        case "REST": if code == 350 { restartOffset = UInt64(command.argument) ?? 0 }
        case "PASV":
            let message = FTPMessage.reply(code: code, isMultiline: false, text: lines[0], consumed: 0)
            if let found = message.passiveEndpoint { endpoint = (found.address.description, found.port, true, false) }
        case "EPSV":
            let message = FTPMessage.reply(code: code, isMultiline: false, text: lines[0], consumed: 0)
            if let port = message.extendedPassivePort { endpoint = (nil, port, true, true) }
        case "PORT" where isDone:
            let message = FTPMessage.command(verb: "PORT", argument: command.argument, consumed: 0)
            if let found = message.passiveEndpoint { endpoint = (found.address.description, found.port, false, false) }
        case "EPRT" where isDone:
            let message = FTPMessage.command(verb: "EPRT", argument: command.argument, consumed: 0)
            if let found = message.extendedEndpoint { endpoint = (found.address, found.port, false, true) }
        case "RETR", "STOR", "STOU", "APPE", "LIST", "NLST", "MLSD":
            if code == 125 || code == 150, let place = endpoint {
                events.append(.dataConnection(FTPDataConnection(
                    address: place.address, port: place.port, isPassive: place.isPassive, isExtended: place.isExtended,
                    isProtected: isProtected, command: command, restartOffset: restartOffset, isBinary: isBinary)))
                endpoint = nil
            }
            if code >= 200 { restartOffset = 0 }
        default: break
        }
    }
}

/// A file or a directory in a list that a server sends.
public struct FTPListEntry: Sendable, Hashable {
    public let name: String
    public let isDirectory: Bool?
    public let size: UInt64?
    /// The facts of MLSD and MLST, with their names in lower case (RFC 3659 §7), or the columns of
    /// a list in the form of Unix: `unix.mode`, `unix.owner`, `unix.group` and `modify`.
    public let facts: [String: String]

    /// Reads the lines that MLSD sends, or those inside the reply to MLST.
    public static func parseFacts(_ text: String) -> [FTPListEntry] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            guard let space = line.firstIndex(of: " "), line[..<space].contains("=") else { return nil }
            let facts = line[..<space].split(separator: ";").reduce(into: [String: String]()) {
                let pair = $1.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                if pair.count == 2 { $0[pair[0].lowercased()] = String(pair[1]) }
            }
            let type = facts["type"]?.lowercased()
            return FTPListEntry(
                name: String(line[line.index(after: space)...]), isDirectory: type.map { $0.hasSuffix("dir") },
                size: (facts["size"] ?? facts["sizd"]).flatMap { UInt64($0) }, facts: facts)
        }
    }

    /// Reads the lines that LIST sends, if they have the form of `ls -l`.
    public static func parseUnixList(_ text: String) -> [FTPListEntry] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            let words = line.split(separator: " ", maxSplits: 8)
            guard words.count == 9, words[0].count >= 10, let kind = words[0].first, "-dlbcps".contains(kind) else { return nil }
            var name = String(words[8])
            var facts = [
                "unix.mode": String(words[0].dropFirst()), "unix.owner": String(words[2]), "unix.group": String(words[3]),
                "modify": words[5...7].joined(separator: " "),
            ]
            if kind == "l", let arrow = name.range(of: " -> ") {
                facts["target"] = String(name[arrow.upperBound...])
                name = String(name[..<arrow.lowerBound])
            }
            return FTPListEntry(name: name, isDirectory: kind == "d", size: UInt64(words[4]), facts: facts)
        }
    }
}
