import Foundation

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
