import Foundation

// MARK: - Ident (RFC 1413)

/// The two ports of a connection, whose user a server wants to know.
public struct IdentRequest: Sendable, Hashable {
    /// The port on the host that is asked, and the one on the host that asks.
    public let serverPort, clientPort: UInt16

    /// Reads one line without its end.
    public static func parse(_ line: String) -> IdentRequest? {
        let parts = line.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count == 2, let first = UInt16(parts[0]), let second = UInt16(parts[1]), first > 0, second > 0 else { return nil }
        return IdentRequest(serverPort: first, clientPort: second)
    }
}

/// The user of a connection, or why it is not told.
public struct IdentReply: Sendable, Hashable {
    public enum Answer: Sendable, Hashable {
        case user(String, system: String)
        case error(String)
    }
    public let request: IdentRequest
    public let answer: Answer

    /// Reads one line without its end. A name can begin with spaces, and can have colons.
    public static func parse(_ line: String) -> IdentReply? {
        let parts = line.split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false)
        guard parts.count >= 3, let request = IdentRequest.parse(String(parts[0])) else { return nil }
        let third = parts[2].trimmingCharacters(in: .whitespaces)
        switch parts[1].trimmingCharacters(in: .whitespaces).uppercased() {
        case "USERID" where parts.count == 4:
            return IdentReply(request: request, answer: .user(parts[3].trimmingCharacters(in: .whitespaces), system: third))
        case "ERROR" where parts.count == 3: return IdentReply(request: request, answer: .error(third.uppercased()))
        default: return nil
        }
    }
}

// MARK: - Finger (RFC 1288)

/// What a client of Finger asks for: all users, one of them, or a user of another host.
public struct FingerRequest: Sendable, Hashable {
    /// `/W` asks for more.
    public let isVerbose: Bool
    /// Empty for the list of all users.
    public let user: String
    /// The hosts that pass the question on, the last one first.
    public let hosts: [String]

    /// Reads one line without its end.
    public init(_ line: String) {
        var rest = line.trimmingCharacters(in: .whitespaces)[...]
        isVerbose = rest.uppercased().hasPrefix("/W") && rest.dropFirst(2).first.map { $0 == " " || $0 == "\t" } ?? true
        if isVerbose { rest = rest.dropFirst(2).drop { $0 == " " || $0 == "\t" } }
        let parts = rest.split(separator: "@", omittingEmptySubsequences: false).map(String.init)
        user = parts.first ?? ""
        hosts = Array(parts.dropFirst())
    }
}
