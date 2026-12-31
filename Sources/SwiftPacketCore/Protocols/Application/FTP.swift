import Foundation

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
        // The numbers are inside parentheses, or start at the first digit: not
        // every server writes the parentheses in a 227 (RFC 1123 §4.1.2.6).
        let target: Substring
        if let open = text.firstIndex(of: "("), let close = text.lastIndex(of: ")"), open < close {
            target = text[text.index(after: open)..<close]
        } else {
            func isDigit(_ character: Character) -> Bool { character.isASCII && character.isNumber }
            target = text.drop { !isDigit($0) }.prefix { isDigit($0) || $0 == "," || $0 == " " }
        }
        let fields = target.split(separator: ",", omittingEmptySubsequences: false)
        let nums = fields.compactMap { UInt8($0.trimmingCharacters(in: .whitespaces)) }
        guard fields.count == 6, nums.count == 6 else { return nil }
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

extension FTPMessage {
    /// The address of a data connection in `EPRT |1|192.0.2.1|5000|` (RFC 2428 §2).
    public var extendedEndpoint: (address: String, port: UInt16)? {
        guard case let .command("EPRT", argument, _) = self, let mark = argument.first else { return nil }
        let fields = argument.split(separator: mark, omittingEmptySubsequences: false).map(String.init)
        guard fields.count == 5, let port = UInt16(fields[3]) else { return nil }
        switch fields[1] {
        case "1": return IPv4Address(string: fields[2]).map { ($0.description, port) }
        case "2": return IPv6Address(string: fields[2]).map { ($0.description, port) }
        default: return nil
        }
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
