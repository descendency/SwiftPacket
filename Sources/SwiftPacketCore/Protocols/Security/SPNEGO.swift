import Foundation

/// The token with which two sides agree on a login mechanism (RFC 4178), as SMB, LDAP and HTTP carry it.
public enum SPNEGOToken: Sendable, Equatable {
    public enum State: Int, Sendable, Hashable { case accepted, incomplete, rejected, requestsMIC }

    /// The mechanisms that a side offers, the preferred one first, and the first token of that one.
    case offer(mechanisms: [String], token: Data?)
    case answer(State?, mechanism: String?, token: Data?)

    /// The token of the chosen mechanism. See ``NTLMMessage`` and ``KerberosMessage/parse(token:)``.
    public var token: Data? {
        switch self {
        case .offer(_, let token), .answer(_, _, let token): token
        }
    }

    /// A short name of a mechanism.
    public static func mechanismName(_ oid: String) -> String? {
        [
            "1.2.840.113554.1.2.2": "kerberos", "1.2.840.48018.1.2.2": "kerberos",
            "1.3.6.1.4.1.311.2.2.10": "ntlm", "1.3.6.1.4.1.311.2.2.30": "negoex",
        ][oid]
    }

    public static func parse(_ data: Data) -> SPNEGOToken? { try? read(data) }

    private static func read(_ data: Data) throws -> SPNEGOToken? {
        var element = try ASN1Element.parse(data)
        if element.isApplication(0) {
            let parts = try element.children()
            guard parts.count == 2, parts[0].oidValue == "1.3.6.1.5.5.2" else { return nil }
            element = parts[1]
        }
        guard element.elementClass == .contextSpecific, element.tagNumber < 2,
            let fields = try element.children().first?.children()
        else { return nil }
        func value(_ tag: UInt64) throws -> ASN1Element? {
            try fields.first { $0.isContextSpecific(tag) }?.children().first
        }
        let token = try value(2)?.content
        if element.tagNumber == 0 {
            return .offer(mechanisms: try value(0)?.children().compactMap(\.oidValue) ?? [], token: token)
        }
        return .answer(
            try value(0)?.signedIntValue.flatMap { State(rawValue: Int($0)) },
            mechanism: try value(1)?.oidValue, token: token)
    }
}
