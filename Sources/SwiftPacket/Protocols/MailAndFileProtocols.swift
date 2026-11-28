import Foundation

// MARK: - Shared Line Framing Helper

private enum LineFramer {
    static func nextLine(in data: Data, maxLength: Int = 8192) -> (line: String, consumed: Int)? {
        guard !data.isEmpty else { return nil }
        let base = data.startIndex
        let limit = min(data.count, maxLength)
        for offset in 0..<limit {
            if data[base + offset] == 0x0A {
                let end = (offset > 0 && data[base + offset - 1] == 0x0D) ? (offset - 1) : offset
                let text = String(decoding: data[base..<(base + end)], as: UTF8.self)
                return (text, offset + 1)
            }
        }
        return nil
    }
}

// MARK: - SMTP (RFC 5321 — SP-30)

/// A statelessly framed SMTP command or server reply line (RFC 5321).
public enum SMTPMessage: Sendable, Equatable {
    /// A client command (e.g. `EHLO`, `MAIL`, `RCPT`, `DATA`, `STARTTLS`, `AUTH`).
    case command(verb: String, argument: String, consumed: Int)
    /// A server reply (`code`, `isMultiline` when `-` follows the 3-digit code, `text`).
    case reply(code: Int, isMultiline: Bool, text: String, consumed: Int)

    /// True if this is a client `STARTTLS` command.
    public var isStartTLS: Bool {
        if case let .command(verb, _, _) = self { return verb == "STARTTLS" }
        return false
    }

    /// True if this is a client `AUTH` command.
    public var isAuth: Bool {
        if case let .command(verb, _, _) = self { return verb == "AUTH" }
        return false
    }

    /// Bytes consumed from the input buffer.
    public var bytesConsumed: Int {
        switch self {
        case let .command(_, _, c), let .reply(_, _, _, c): return c
        }
    }
}

/// Stateless SMTP command/reply framer.
public enum SMTPFramer {
    /// Fast prefix heuristic for SMTP server greetings (`"220 "`, `"220-"`).
    public static func looksLikeSMTPGreeting(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let b = data.startIndex
        return data[b] == 0x32 && data[b + 1] == 0x32 && data[b + 2] == 0x30
            && (data[b + 3] == 0x20 || data[b + 3] == 0x2D)
    }

    /// Parses one SMTP command or reply line from the start of `data`, or `nil`
    /// if incomplete or not a valid SMTP line.
    public static func parse(_ data: Data) -> SMTPMessage? {
        guard let (line, consumed) = LineFramer.nextLine(in: data) else { return nil }
        guard !line.isEmpty else { return nil }

        // Server reply: 3 ASCII digits followed by end-of-line, space, or '-'.
        if line.count >= 3 {
            let prefix3 = line.prefix(3)
            if prefix3.allSatisfy({ $0.isASCII && $0.isNumber }), let code = Int(prefix3) {
                if line.count == 3 {
                    return .reply(code: code, isMultiline: false, text: "", consumed: consumed)
                }
                let sepIdx = line.index(line.startIndex, offsetBy: 3)
                let sep = line[sepIdx]
                if sep == " " || sep == "-" {
                    let rest = String(line[line.index(after: sepIdx)...])
                    return .reply(code: code, isMultiline: sep == "-", text: rest, consumed: consumed)
                }
            }
        }

        // Client command: alphabetic verb (2..16 chars) + optional space + argument.
        let parts = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
        let rawVerb = String(parts[0])
        guard (2...16).contains(rawVerb.count),
            rawVerb.allSatisfy({ $0.isASCII && $0.isLetter })
        else { return nil }
        let arg = parts.count > 1 ? String(parts[1]) : ""
        return .command(verb: rawVerb.uppercased(), argument: arg, consumed: consumed)
    }
}

// MARK: - FTP (RFC 959 / RFC 2428 — SP-30)

/// A statelessly framed FTP control-channel command or reply (RFC 959).
public enum FTPMessage: Sendable, Equatable {
    case command(verb: String, argument: String, consumed: Int)
    case reply(code: Int, isMultiline: Bool, text: String, consumed: Int)

    /// Bytes consumed from the input buffer.
    public var bytesConsumed: Int {
        switch self {
        case let .command(_, _, c), let .reply(_, _, _, c): return c
        }
    }

    /// True for `AUTH TLS` / `AUTH SSL` upgrade commands.
    public var isAuthTLS: Bool {
        if case let .command(verb, arg, _) = self, verb == "AUTH" {
            let upper = arg.uppercased()
            return upper == "TLS" || upper == "SSL"
        }
        return false
    }

    /// Extracts the `(IPv4Address, port)` advertised in a `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`
    /// reply or a client `PORT h1,h2,h3,h4,p1,p2` command, if present.
    public var passiveEndpoint: (address: IPv4Address, port: UInt16)? {
        let text: String
        switch self {
        case let .reply(227, _, t, _): text = t
        case let .command("PORT", arg, _): text = arg
        default: return nil
        }
        // Extract digits inside parentheses if present (227), otherwise the whole argument (PORT).
        let target: Substring
        if let open = text.firstIndex(of: "("), let close = text.lastIndex(of: ")"), open < close {
            target = text[text.index(after: open)..<close]
        } else {
            target = text[...]
        }
        let nums = target.split(separator: ",").compactMap {
            UInt8($0.trimmingCharacters(in: .whitespaces))
        }
        guard nums.count == 6 else { return nil }
        let ip = IPv4Address(nums[0], nums[1], nums[2], nums[3])
        let port = UInt16(nums[4]) << 8 | UInt16(nums[5])
        return (ip, port)
    }

    /// Extracts the TCP port from an RFC 2428 `229 Entering Extended Passive Mode (|||port|)` reply.
    public var extendedPassivePort: UInt16? {
        guard case let .reply(229, _, text, _) = self else { return nil }
        guard let open = text.firstIndex(of: "("), let close = text.lastIndex(of: ")"), open < close else {
            return nil
        }
        let inner = text[text.index(after: open)..<close]
        guard let delimiter = inner.first else { return nil }
        let fields = inner.split(separator: delimiter, omittingEmptySubsequences: false)
        // Format: d d d port d -> 5 elements where index 3 is port.
        guard fields.count == 5, let port = UInt16(fields[3]) else { return nil }
        return port
    }
}

/// Stateless FTP control-channel command/reply framer.
public enum FTPFramer {
    public static func parse(_ data: Data) -> FTPMessage? {
        guard let smtp = SMTPFramer.parse(data) else { return nil }
        switch smtp {
        case let .command(verb, arg, consumed):
            return .command(verb: verb, argument: arg, consumed: consumed)
        case let .reply(code, isMultiline, text, consumed):
            return .reply(code: code, isMultiline: isMultiline, text: text, consumed: consumed)
        }
    }
}

// MARK: - IMAP (RFC 9051 — SP-30)

/// A statelessly framed IMAP4 client command or server response line (RFC 9051).
public struct IMAPMessage: Sendable, Equatable {
    /// Command/response tag (`"A001"`, `"*"` for untagged, `"+"` for continuation).
    public let tag: String
    /// Uppercased command or status keyword (`"LOGIN"`, `"STARTTLS"`, `"AUTHENTICATE"`, `"OK"`, `"NO"`, `"BAD"`, `"CAPABILITY"`, …).
    public let commandOrStatus: String
    /// Remaining arguments/text after the keyword.
    public let arguments: String
    /// Bytes consumed from the input buffer.
    public let bytesConsumed: Int

    public var isUntagged: Bool { tag == "*" }
    public var isContinuation: Bool { tag == "+" }
    public var isStartTLS: Bool { commandOrStatus == "STARTTLS" }
    public var isAuthOrLogin: Bool {
        commandOrStatus == "LOGIN" || commandOrStatus == "AUTHENTICATE"
    }
}

/// Stateless IMAP4 line framer.
public enum IMAPFramer {
    /// Fast prefix heuristic for IMAP server greetings (`"* OK "`, `"* PREAUTH "`).
    public static func looksLikeIMAPGreeting(_ data: Data) -> Bool {
        data.starts(with: Array("* OK".utf8)) || data.starts(with: Array("* PREAUTH".utf8))
    }

    /// Parses one IMAP tagged/untagged/continuation line from the start of `data`.
    public static func parse(_ data: Data) -> IMAPMessage? {
        guard let (line, consumed) = LineFramer.nextLine(in: data), !line.isEmpty else { return nil }
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count >= 2 else {
            if parts[0] == "+" {
                return IMAPMessage(tag: "+", commandOrStatus: "", arguments: "", bytesConsumed: consumed)
            }
            return nil
        }
        let tag = String(parts[0])
        guard !tag.isEmpty, tag.count <= 32,
            tag.allSatisfy({ ch in
                guard let a = ch.asciiValue else { return false }
                return a >= 0x21 && a < 0x7F
            })
        else { return nil }

        let keyword = String(parts[1]).uppercased()
        let args = parts.count >= 3 ? String(parts[2]) : ""
        return IMAPMessage(
            tag: tag,
            commandOrStatus: keyword,
            arguments: args,
            bytesConsumed: consumed)
    }
}

// MARK: - POP3 (RFC 1939 — SP-30)

/// A statelessly framed POP3 command or server status line (RFC 1939).
public enum POP3Message: Sendable, Equatable {
    case command(verb: String, argument: String, consumed: Int)
    case response(ok: Bool, text: String, consumed: Int)

    public var bytesConsumed: Int {
        switch self {
        case let .command(_, _, c), let .response(_, _, c): return c
        }
    }

    public var isSTLS: Bool {
        if case let .command(verb, _, _) = self { return verb == "STLS" }
        return false
    }

    public var isAuthCommand: Bool {
        if case let .command(verb, _, _) = self {
            return verb == "USER" || verb == "PASS" || verb == "APOP" || verb == "AUTH"
        }
        return false
    }
}

/// Stateless POP3 command/response framer.
public enum POP3Framer {
    public static func looksLikePOP3Greeting(_ data: Data) -> Bool {
        data.starts(with: Array("+OK".utf8))
    }

    public static func parse(_ data: Data) -> POP3Message? {
        guard let (line, consumed) = LineFramer.nextLine(in: data), !line.isEmpty else { return nil }
        if line == "+OK" || line.hasPrefix("+OK ") {
            let text = line.count > 4 ? String(line.dropFirst(4)) : ""
            return .response(ok: true, text: text, consumed: consumed)
        }
        if line == "-ERR" || line.hasPrefix("-ERR ") {
            let text = line.count > 5 ? String(line.dropFirst(5)) : ""
            return .response(ok: false, text: text, consumed: consumed)
        }
        let parts = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
        let verb = String(parts[0])
        guard (3...8).contains(verb.count),
            verb.allSatisfy({ $0.isASCII && $0.isLetter })
        else { return nil }
        let arg = parts.count > 1 ? String(parts[1]) : ""
        return .command(verb: verb.uppercased(), argument: arg, consumed: consumed)
    }
}
