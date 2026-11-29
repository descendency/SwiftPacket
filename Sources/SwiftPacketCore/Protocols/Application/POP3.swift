import Foundation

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
