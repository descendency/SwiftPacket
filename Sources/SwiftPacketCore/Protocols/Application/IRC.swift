import Foundation

// MARK: - IRC (RFC 1459 and 2812, TCP 6667)

/// One line of IRC: a command of the client, or a message or a numeric answer
/// of the server.
public struct IRCMessage: Sendable, Hashable {
    /// The tags of IRCv3, such as `time=...`, as they are on the wire.
    public var tags: [String]
    /// Who it is from, such as `nick!user@host`. Clients leave it out.
    public var source: String?
    /// In capitals. Three digits for an answer.
    public var command: String
    public var parameters: [String]

    /// `line` comes without its line break.
    public static func parse(_ line: String) -> IRCMessage? {
        var rest = line[...]
        func word() -> Substring {
            let end = rest.firstIndex(of: " ") ?? rest.endIndex
            let word = rest[..<end]
            rest = rest[end...].drop { $0 == " " }
            return word
        }
        var result = IRCMessage(tags: [], source: nil, command: "", parameters: [])
        if rest.first == "@" { result.tags = word().dropFirst().split(separator: ";").map(String.init) }
        if rest.first == ":" { result.source = String(word().dropFirst()) }
        let command = word()
        let isNumber = command.utf8.count == 3 && command.utf8.allSatisfy { 0x30...0x39 ~= $0 }
        guard isNumber || !command.isEmpty && command.utf8.allSatisfy({ 0x41...0x5A ~= $0 & 0xDF }) else { return nil }
        result.command = command.uppercased()
        while !rest.isEmpty {
            if rest.first == ":" {
                result.parameters.append(String(rest.dropFirst()))
                break
            }
            result.parameters.append(String(word()))
        }
        return result
    }

    /// The number of an answer.
    public var number: Int? { command.utf8.first.map { 0x30...0x39 ~= $0 } == true ? Int(command) : nil }

    /// The name in `source`.
    public var nickname: String? {
        source.map { source in String(source.prefix { $0 != "!" && $0 != "@" }) }
    }

    /// The command of the Client-To-Client Protocol in this message, such as
    /// `VERSION` or `DCC SEND`, with its arguments.
    public var clientCommand: String? {
        guard command == "PRIVMSG" || command == "NOTICE", parameters.count > 1, let text = parameters.last,
            text.utf8.first == 1
        else { return nil }
        let inner = text.dropFirst()
        return String(inner.utf8.last == 1 ? inner.dropLast() : inner)
    }

    /// What the message offers to another client, if it is an offer of DCC.
    public var directOffer: IRCDirectOffer? { clientCommand.flatMap(IRCDirectOffer.init) }
}

/// An offer to connect directly to another client, for a file or a talk:
/// `DCC SEND name address port size`.
public struct IRCDirectOffer: Sendable, Hashable {
    /// `SEND`, `CHAT`, `RESUME` or `ACCEPT`.
    public var kind: String
    public var name: String
    /// `nil` for the kinds that only name a port.
    public var address: String?
    /// 0 if the other side is to listen.
    public var port: UInt16
    /// The size, or for RESUME and ACCEPT the place to continue at.
    public var size: UInt64?
    /// The number of an offer to a client that has to listen itself. In the
    /// answer with its address, that client gets the file all the same.
    public var token: String?

    /// `text` is the command of the message, such as `DCC SEND a.txt 167772161 5000 12`.
    public init?(_ text: String) {
        var rest = text[...]
        func word() -> String? {
            rest = rest.drop { $0 == " " }
            // A name with spaces is in quotes.
            if rest.first == "\"", let end = rest.dropFirst().firstIndex(of: "\"") {
                let word = String(rest[rest.index(after: rest.startIndex)..<end])
                rest = rest[rest.index(after: end)...]
                return word
            }
            guard !rest.isEmpty else { return nil }
            let end = rest.firstIndex(of: " ") ?? rest.endIndex
            defer { rest = rest[end...] }
            return String(rest[..<end])
        }
        guard word()?.uppercased() == "DCC", let kind = word()?.uppercased(), let name = word() else { return nil }
        var address: String?
        switch kind {
        case "SEND", "SSEND", "CHAT", "SCHAT":
            guard let text = word() else { return nil }
            if let number = UInt32(text) {
                address = (0..<4).map { String(number >> (24 - 8 * $0) & 0xFF) }.joined(separator: ".")
            } else if text.contains(":") || text.split(separator: ".").count == 4 {
                address = text
            } else {
                return nil
            }
        case "RESUME", "ACCEPT": break
        default: return nil
        }
        guard let port = word().flatMap({ UInt16($0) }) else { return nil }
        (self.kind, self.name, self.address, self.port) = (kind, name, address, port)
        size = word().flatMap { UInt64($0) }
        token = word().flatMap { $0.utf8.allSatisfy { 0x30...0x39 ~= $0 } ? $0 : nil }
    }
}
