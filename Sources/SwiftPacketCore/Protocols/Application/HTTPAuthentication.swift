import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// A challenge or the credentials that answer it, in the fields of HTTP and SIP (RFC 9110 §11).
public struct HTTPAuthentication: Sendable, Hashable {
    /// Such as `Basic`, as it was written.
    public let scheme: String
    /// What follows the scheme if it is not a list of parameters.
    public let token: String?
    /// Names are in lower case.
    public let parameters: [String: String]

    /// Reads one challenge or one set of credentials.
    public init?(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespaces)
        let word = text.prefix { $0 != " " && $0 != "\t" }
        guard !word.isEmpty, word.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F && $0 != 0x2C && $0 != 0x3D && $0 != 0x22 }) else { return nil }
        scheme = String(word)
        let rest = text[word.endIndex...].trimmingCharacters(in: .whitespaces)
        var found: [String: String] = [:]
        for item in MIMEValue.split(rest, at: ",") {
            guard let equals = item.firstIndex(of: "=") else { continue }
            let name = item[..<equals].trimmingCharacters(in: .whitespaces).lowercased()
            let value = item[item.index(after: equals)...].trimmingCharacters(in: .whitespaces)
            // Base64 may end with equals signs, which have no value behind them.
            if value.isEmpty || value.allSatisfy({ $0 == "=" }) || name.isEmpty { continue }
            found[name] = MIMEValue.unquoted(value)
        }
        parameters = found
        token = found.isEmpty && !rest.isEmpty ? rest : nil
    }

    /// Reads the challenges of one field, which may hold several.
    public static func parseList(_ text: String) -> [HTTPAuthentication] {
        var items = [String]()
        for item in MIMEValue.split(text, at: ",") {
            let trimmed = item.trimmingCharacters(in: .whitespaces)
            // A new challenge starts with a word and a blank, or has no equals sign at all.
            let name = trimmed.prefix { $0 != "=" }.trimmingCharacters(in: .whitespaces)
            if items.isEmpty || name.contains(" ") || !trimmed.contains("=") {
                items.append(trimmed)
            } else {
                items[items.count - 1] += ", " + trimmed
            }
        }
        return items.compactMap(HTTPAuthentication.init)
    }

    /// The name and the password of the Basic scheme (RFC 7617).
    public var basicCredentials: (username: String, password: String)? {
        guard scheme.lowercased() == "basic", let token else { return nil }
        let text = String(decoding: MIMEText.base64(Data(token.utf8)), as: UTF8.self)
        guard let colon = text.firstIndex(of: ":") else { return nil }
        return (String(text[..<colon]), String(text[text.index(after: colon)...]))
    }
    /// The token of the Bearer scheme (RFC 6750).
    public var bearerToken: String? { scheme.lowercased() == "bearer" ? token : nil }
    /// Who logs in with the Basic or the Digest scheme.
    public var username: String? { basicCredentials?.username ?? parameters["username"] }
    public var realm: String? { parameters["realm"] }

    /// Whether the credentials of the Digest scheme fit `password` (RFC 7616). Returns nil for other
    /// schemes and unknown algorithms.
    public func isAuthentic(password: String, method: String, body: Data = Data()) -> Bool? {
        guard scheme.lowercased() == "digest", let user = parameters["username"], let realm, let nonce = parameters["nonce"],
            let uri = parameters["uri"], let response = parameters["response"]
        else { return nil }
        let algorithm = (parameters["algorithm"] ?? "MD5").uppercased()
        let isSession = algorithm.hasSuffix("-SESS")
        let hash: (Data) -> String
        switch isSession ? String(algorithm.dropLast(5)) : algorithm {
        case "MD5": hash = { LowercaseHex.string(digest: Insecure.MD5.hash(data: $0)) }
        case "SHA-256": hash = { LowercaseHex.string(digest: SHA256.hash(data: $0)) }
        case "SHA-512-256": return nil
        default: return nil
        }
        func digest(_ text: String) -> String { hash(Data(text.utf8)) }
        let (count, own) = (parameters["nc"] ?? "", parameters["cnonce"] ?? "")
        var secret = digest("\(user):\(realm):\(password)")
        if isSession { secret = digest("\(secret):\(nonce):\(own)") }
        let quality = parameters["qop"]?.lowercased()
        let request = quality == "auth-int" ? digest("\(method):\(uri):\(hash(body))") : digest("\(method):\(uri)")
        let proof = quality.map { digest("\(secret):\(nonce):\(count):\(own):\($0):\(request)") } ?? digest("\(secret):\(nonce):\(request)")
        return proof == response.lowercased()
    }
}
