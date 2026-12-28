import Foundation

// MARK: - IMAP (RFC 9051 — SP-30)

/// A statelessly framed IMAP4 client command or server response line (RFC 9051).
public struct IMAPMessage: Sendable, Equatable {
    /// Command/response tag (`"A001"`, `"*"` for untagged, `"+"` for continuation).
    public let tag: String
    /// Uppercased command or status keyword (`"LOGIN"`, `"STARTTLS"`, `"AUTHENTICATE"`, `"OK"`, `"NO"`, `"BAD"`, `"CAPABILITY"`, …).
    /// Empty for a continuation, which has none.
    public let commandOrStatus: String
    /// Remaining arguments/text after the keyword, or after the `+` of a continuation.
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

        if tag == "+" {
            return IMAPMessage(
                tag: tag, commandOrStatus: "", arguments: String(line.dropFirst(2)), bytesConsumed: consumed)
        }
        let keyword = String(parts[1]).uppercased()
        let args = parts.count >= 3 ? String(parts[2]) : ""
        return IMAPMessage(
            tag: tag,
            commandOrStatus: keyword,
            arguments: args,
            bytesConsumed: consumed)
    }
}
