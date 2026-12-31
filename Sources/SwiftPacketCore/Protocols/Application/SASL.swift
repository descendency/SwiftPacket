import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// A login with the Simple Authentication and Security Layer (RFC 4422), as mail and directory
/// protocols carry it.
public struct SASLExchange: Sendable, Equatable {
    public struct Message: Sendable, Equatable {
        public let fromServer: Bool
        public let bytes: Data
    }
    /// The name in capital letters, such as `PLAIN` or `SCRAM-SHA-256`.
    public let mechanism: String
    /// Whether the client sent its first message together with the command.
    public let hasInitialResponse: Bool
    /// Every message without its base64 text.
    public internal(set) var messages: [Message]
    /// Whether the client gave up with `*`.
    public internal(set) var isCancelled = false

    public init(mechanism: String, initialResponse: Data?) {
        self.mechanism = mechanism.uppercased()
        hasInitialResponse = initialResponse != nil
        messages = initialResponse.map { [Message(fromServer: false, bytes: $0)] } ?? []
    }

    /// Reads the words after an AUTH or AUTHENTICATE command.
    init?(arguments: String) {
        let words = arguments.split(separator: " ")
        guard let first = words.first else { return nil }
        // One equals sign stands for an empty message (RFC 4954 §4).
        self.init(mechanism: String(first), initialResponse: words.count > 1 ? MIMEText.base64(Data(words[1].utf8)) : nil)
    }

    mutating func add(_ line: String, fromServer: Bool) {
        if !fromServer, line == "*" { isCancelled = true; return }
        messages.append(Message(fromServer: fromServer, bytes: MIMEText.base64(Data(line.utf8))))
    }

    public var challenges: [Data] { messages.filter(\.fromServer).map(\.bytes) }
    public var responses: [Data] { messages.filter { !$0.fromServer }.map(\.bytes) }

    private func fields(_ bytes: Data, separator: UInt8) -> [String] {
        bytes.split(separator: separator, omittingEmptySubsequences: false).map { String(decoding: $0, as: UTF8.self) }
    }
    /// The attributes of a SCRAM message (RFC 5802 §7).
    private func attributes(_ bytes: Data) -> [Substring: String] {
        var result: [Substring: String] = [:]
        for item in fields(bytes, separator: 0x2C) where item.dropFirst().first == "=" {
            if result[item.prefix(1)] == nil { result[item.prefix(1)] = String(item.dropFirst(2)) }
        }
        return result
    }

    /// Who logs in.
    public var username: String? {
        guard let first = responses.first else { return nil }
        switch mechanism {
        case "PLAIN":
            let parts = fields(first, separator: 0)
            return parts.count == 3 ? parts[1] : nil
        case "LOGIN": return String(decoding: first, as: UTF8.self)
        case "CRAM-MD5":
            let text = String(decoding: first, as: UTF8.self)
            return text.lastIndex(of: " ").map { String(text[..<$0]) }
        case "EXTERNAL":
            return first.isEmpty ? nil : String(decoding: first, as: UTF8.self)
        case "ANONYMOUS": return nil
        case "OAUTHBEARER", "OAUTH10A":
            // The header of RFC 5801 comes first: n,a=user,
            let parts = fields(first.prefix { $0 != 1 }, separator: 0x2C)
            return parts.first { $0.hasPrefix("a=") }.map { Self.name(String($0.dropFirst(2))) }
        case "XOAUTH2":
            return fields(first, separator: 1).first { $0.hasPrefix("user=") }.map { String($0.dropFirst(5)) }
        case _ where mechanism.hasPrefix("SCRAM-"): return attributes(first)["n"].map(Self.name)
        default: return nil
        }
    }
    /// `=2C` and `=3D` stand for a comma and an equals sign (RFC 5802 §5.1).
    private static func name(_ text: String) -> String {
        text.replacingOccurrences(of: "=2C", with: ",").replacingOccurrences(of: "=3D", with: "=")
    }

    /// The account to act for, if the client names one besides ``username``.
    public var authorizationIdentity: String? {
        guard let first = responses.first else { return nil }
        if mechanism == "PLAIN" {
            let parts = fields(first, separator: 0)
            return parts.count == 3 && !parts[0].isEmpty ? parts[0] : nil
        }
        guard mechanism.hasPrefix("SCRAM-") else { return nil }
        return attributes(first)["a"].map(Self.name)
    }

    /// The password, which some mechanisms send in clear.
    public var password: String? {
        switch mechanism {
        case "PLAIN":
            let parts = responses.first.map { fields($0, separator: 0) } ?? []
            return parts.count == 3 ? parts[2] : nil
        case "LOGIN": return responses.count > 1 ? String(decoding: responses[1], as: UTF8.self) : nil
        default: return nil
        }
    }

    /// The token of an OAuth login.
    public var bearerToken: String? {
        guard mechanism == "OAUTHBEARER" || mechanism == "XOAUTH2", let first = responses.first else { return nil }
        guard let field = fields(first, separator: 1).first(where: { $0.lowercased().hasPrefix("auth=bearer ") }) else { return nil }
        return String(field.dropFirst(12))
    }

    /// The numbers of a SCRAM login: how often the server hashes the password, and its salt.
    public var scramParameters: (iterations: Int, salt: Data)? {
        guard mechanism.hasPrefix("SCRAM-"), let first = challenges.first(where: { !$0.isEmpty }) else { return nil }
        let values = attributes(first)
        guard let count = values["i"].flatMap(Int.init), let salt = values["s"] else { return nil }
        return (count, MIMEText.base64(Data(salt.utf8)))
    }

    /// Whether the answer to a CRAM-MD5 challenge fits `password` (RFC 2195).
    public func isAuthentic(password: String) -> Bool? {
        guard mechanism == "CRAM-MD5", let challenge = challenges.first, let answer = responses.first else { return nil }
        let text = String(decoding: answer, as: UTF8.self)
        guard let space = text.lastIndex(of: " ") else { return false }
        let code = HMAC<Insecure.MD5>.authenticationCode(for: challenge, using: SymmetricKey(data: Data(password.utf8)))
        return LowercaseHex.string(Data(code)) == text[text.index(after: space)...].lowercased()
    }
}
