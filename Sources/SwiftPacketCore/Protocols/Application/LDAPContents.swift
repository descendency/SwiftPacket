import Foundation

/// Every field of an LDAP operation (RFC 4511).
public enum LDAPBody: Sendable, Equatable {
    case bind(version: Int, name: String, LDAPCredentials)
    case bindResult(LDAPResult, serverCredentials: Data?)
    case unbind
    case search(LDAPSearch)
    case entry(name: String, [LDAPAttribute])
    case reference([String])
    case searchResult(LDAPResult)
    case modify(name: String, [LDAPChange])
    case modifyResult(LDAPResult)
    case add(name: String, [LDAPAttribute])
    case addResult(LDAPResult)
    case delete(name: String)
    case deleteResult(LDAPResult)
    case modifyName(name: String, newRDN: String, deletesOldRDN: Bool, newSuperior: String?)
    case modifyNameResult(LDAPResult)
    case compare(name: String, attribute: String, value: Data)
    case compareResult(LDAPResult)
    case abandon(messageID: Int)
    case extended(oid: String, value: Data?)
    case extendedResult(LDAPResult, oid: String?, value: Data?)
    case intermediate(oid: String?, value: Data?)

    /// The result, if this is the last message of an operation.
    public var result: LDAPResult? {
        switch self {
        case .bindResult(let result, _), .searchResult(let result), .modifyResult(let result), .addResult(let result),
            .deleteResult(let result), .modifyNameResult(let result), .compareResult(let result),
            .extendedResult(let result, _, _):
            result
        default: nil
        }
    }
}

public enum LDAPCredentials: Sendable, Equatable {
    /// A password in the clear. An empty one means an anonymous or unauthenticated login.
    case simple(Data)
    case sasl(mechanism: String, Data?)
    case other(tag: UInt64, Data)
}

public struct LDAPResult: Sendable, Equatable {
    public let code: Int
    public let matchedName: String
    public let message: String
    public let referrals: [String]

    private static let names: [Int: String] = [
        0: "success", 1: "operationsError", 2: "protocolError", 3: "timeLimitExceeded", 4: "sizeLimitExceeded",
        5: "compareFalse", 6: "compareTrue", 7: "authMethodNotSupported", 8: "strongerAuthRequired", 10: "referral",
        11: "adminLimitExceeded", 12: "unavailableCriticalExtension", 13: "confidentialityRequired",
        14: "saslBindInProgress", 16: "noSuchAttribute", 17: "undefinedAttributeType", 18: "inappropriateMatching",
        19: "constraintViolation", 20: "attributeOrValueExists", 21: "invalidAttributeSyntax", 32: "noSuchObject",
        33: "aliasProblem", 34: "invalidDNSyntax", 36: "aliasDereferencingProblem", 48: "inappropriateAuthentication",
        49: "invalidCredentials", 50: "insufficientAccessRights", 51: "busy", 52: "unavailable",
        53: "unwillingToPerform", 54: "loopDetect", 64: "namingViolation", 65: "objectClassViolation",
        66: "notAllowedOnNonLeaf", 67: "notAllowedOnRDN", 68: "entryAlreadyExists", 69: "objectClassModsProhibited",
        71: "affectsMultipleDSAs", 80: "other", 118: "canceled", 119: "noSuchOperation", 120: "tooLate",
        121: "cannotCancel", 122: "assertionFailed", 123: "authorizationDenied",
    ]
    /// The name of ``code`` in RFC 4511 or the document that added it.
    public var name: String? { Self.names[code] }

    init(_ fields: ArraySlice<ASN1Element>) throws {
        guard fields.count >= 3, let code = fields.first?.signedIntValue.flatMap(Int.init(exactly:)) else {
            throw DecodingError.malformed("An LDAP result lacks its code")
        }
        let start = fields.startIndex
        self.code = code
        matchedName = fields[start + 1].ldapText
        message = fields[start + 2].ldapText
        referrals = try fields.first { $0.isContextSpecific(3) }?.children().map(\.ldapText) ?? []
    }
}

public struct LDAPAttribute: Sendable, Equatable {
    public let name: String
    public let values: [Data]
    public var texts: [String] { values.map { String(decoding: $0, as: UTF8.self) } }

    init(_ element: ASN1Element) throws {
        let parts = try element.children()
        guard parts.count >= 2 else { throw DecodingError.malformed("An LDAP attribute lacks its values") }
        name = parts[0].ldapText
        values = try parts[1].children().map(\.content)
    }
}

public struct LDAPChange: Sendable, Equatable {
    public enum Kind: Int, Sendable, Hashable { case add, delete, replace, increment }
    public let kind: Kind
    public let attribute: LDAPAttribute
}

public struct LDAPSearch: Sendable, Equatable {
    public enum Scope: Int, Sendable, Hashable { case base, oneLevel, subtree, subordinates }
    public let base: String
    public let scope: Scope
    /// 0 never follows aliases and 3 always does.
    public let aliasHandling: Int
    /// Zero for no limit, as is ``timeLimit`` in seconds.
    public let sizeLimit: Int
    public let timeLimit: Int
    public let typesOnly: Bool
    public let filter: LDAPFilter
    /// Empty for all user attributes.
    public let attributes: [String]
}

public indirect enum LDAPFilter: Sendable, Equatable, CustomStringConvertible {
    case and([LDAPFilter])
    case or([LDAPFilter])
    case not(LDAPFilter)
    case equals(String, Data)
    case substrings(String, initial: Data?, any: [Data], final: Data?)
    case greaterOrEqual(String, Data)
    case lessOrEqual(String, Data)
    case present(String)
    case approximatelyEquals(String, Data)
    case matches(rule: String?, attribute: String?, value: Data, includesNameAttributes: Bool)

    init(_ element: ASN1Element, depth: Int = 0) throws {
        guard element.elementClass == .contextSpecific, depth < 64 else {
            throw DecodingError.malformed("An LDAP filter has an unknown form")
        }
        func pair() throws -> (String, Data) {
            let parts = try element.children()
            guard parts.count == 2 else { throw DecodingError.malformed("An LDAP comparison needs two parts") }
            return (parts[0].ldapText, parts[1].content)
        }
        func list() throws -> [LDAPFilter] { try element.children().map { try LDAPFilter($0, depth: depth + 1) } }
        switch element.tagNumber {
        case 0: self = .and(try list())
        case 1: self = .or(try list())
        case 2:
            guard let part = try list().first else { throw DecodingError.malformed("An LDAP negation is empty") }
            self = .not(part)
        case 3: self = try { .equals($0.0, $0.1) }(pair())
        case 4:
            let parts = try element.children()
            guard parts.count == 2 else { throw DecodingError.malformed("An LDAP comparison needs two parts") }
            let texts = try parts[1].children()
            self = .substrings(
                parts[0].ldapText, initial: texts.first { $0.tagNumber == 0 }?.content,
                any: texts.filter { $0.tagNumber == 1 }.map(\.content), final: texts.first { $0.tagNumber == 2 }?.content)
        case 5: self = try { .greaterOrEqual($0.0, $0.1) }(pair())
        case 6: self = try { .lessOrEqual($0.0, $0.1) }(pair())
        case 7: self = .present(element.ldapText)
        case 8: self = try { .approximatelyEquals($0.0, $0.1) }(pair())
        case 9:
            let parts = try element.children()
            func part(_ tag: UInt64) -> ASN1Element? { parts.first { $0.isContextSpecific(tag) } }
            self = .matches(
                rule: part(1)?.ldapText, attribute: part(2)?.ldapText, value: part(3)?.content ?? Data(),
                includesNameAttributes: part(4)?.content.first.map { $0 != 0 } ?? false)
        default: throw DecodingError.malformed("An LDAP filter has an unknown form")
        }
    }

    /// The form of RFC 4515, such as `(&(cn=a)(mail=*))`.
    public var description: String {
        func text(_ value: Data) -> String {
            guard let text = String(data: value, encoding: .utf8) else {
                return value.map { "\\" + String(format: "%02x", $0) }.joined()
            }
            return text.unicodeScalars.map { scalar in
                "*()\\\0".unicodeScalars.contains(scalar) ? "\\" + String(format: "%02x", scalar.value) : String(scalar)
            }.joined()
        }
        switch self {
        case .and(let list): return "(&" + list.map(\.description).joined() + ")"
        case .or(let list): return "(|" + list.map(\.description).joined() + ")"
        case .not(let filter): return "(!\(filter))"
        case .equals(let name, let value): return "(\(name)=\(text(value)))"
        case .substrings(let name, let first, let middle, let last):
            let parts = [first.map(text) ?? ""] + middle.map(text) + [last.map(text) ?? ""]
            return "(\(name)=\(parts.joined(separator: "*")))"
        case .greaterOrEqual(let name, let value): return "(\(name)>=\(text(value)))"
        case .lessOrEqual(let name, let value): return "(\(name)<=\(text(value)))"
        case .present(let name): return "(\(name)=*)"
        case .approximatelyEquals(let name, let value): return "(\(name)~=\(text(value)))"
        case .matches(let rule, let name, let value, let includesNames):
            return "(\(name ?? "")\(includesNames ? ":dn" : "")\(rule.map { ":" + $0 } ?? ""):=\(text(value)))"
        }
    }
}

/// An extension of a request or a response (RFC 4511 §4.1.11).
public struct LDAPControl: Sendable, Equatable {
    public let oid: String
    /// The server must refuse the operation if it does not know the control.
    public let isCritical: Bool
    public let value: Data?

    private static let names: [String: String] = [
        "1.2.840.113556.1.4.319": "paged-results", "1.2.840.113556.1.4.473": "server-sort",
        "1.2.840.113556.1.4.474": "server-sort-response", "2.16.840.1.113730.3.4.2": "manage-dsa-it",
        "1.3.6.1.1.13.1": "pre-read", "1.3.6.1.1.13.2": "post-read", "1.3.6.1.1.12": "assertion",
        "2.16.840.1.113730.3.4.18": "proxied-authorization", "1.3.6.1.4.1.4203.1.9.1.1": "sync-request",
        "1.3.6.1.4.1.4203.1.9.1.2": "sync-state", "1.3.6.1.4.1.4203.1.9.1.3": "sync-done",
        "1.3.6.1.4.1.42.2.27.8.5.1": "password-policy", "1.2.840.113556.1.4.801": "sd-flags",
        "1.2.840.113556.1.4.417": "show-deleted", "1.2.840.113556.1.4.805": "tree-delete",
        "1.2.840.113556.1.4.528": "notification", "1.2.840.113556.1.4.841": "dirsync",
        "1.2.840.113556.1.4.1413": "permissive-modify", "1.2.840.113556.1.4.529": "extended-dn",
        "1.2.840.113556.1.4.1339": "domain-scope", "1.2.840.113556.1.4.1340": "search-options",
        "2.16.840.1.113730.3.4.9": "virtual-list-view", "2.16.840.1.113730.3.4.10": "virtual-list-view-response",
    ]
    /// A short name of a control in common use.
    public var name: String? { Self.names[oid] }

    /// The meaning of the value of the most common controls.
    public enum Content: Sendable, Equatable {
        /// The wanted or estimated number of entries, and the place to go on from.
        case pagedResults(size: Int, cookie: Data)
        case sortKeys([(attribute: String, rule: String?, isReversed: Bool)])
        case number(Int)
        /// 1 refreshes only, and 3 goes on with changes. The cookie is that of an earlier session.
        case syncRequest(mode: Int, cookie: Data?)
        /// 0 present, 1 added, 2 modified, 3 deleted.
        case syncState(Int, entryID: Data)
        case dirSync(flags: Int, limit: Int, cookie: Data)
        case attributes([String])
        case entry(name: String, [LDAPAttribute])
        case filter(LDAPFilter)
        case identity(String)
        case none
        case other(Data)

        public static func == (left: Content, right: Content) -> Bool {
            switch (left, right) {
            case (.pagedResults(let a, let b), .pagedResults(let c, let d)): a == c && b == d
            case (.sortKeys(let a), .sortKeys(let b)):
                a.elementsEqual(b) { $0.attribute == $1.attribute && $0.rule == $1.rule && $0.isReversed == $1.isReversed }
            case (.number(let a), .number(let b)): a == b
            case (.syncRequest(let a, let b), .syncRequest(let c, let d)): a == c && b == d
            case (.syncState(let a, let b), .syncState(let c, let d)): a == c && b == d
            case (.dirSync(let a, let b, let c), .dirSync(let d, let e, let f)): a == d && b == e && c == f
            case (.attributes(let a), .attributes(let b)): a == b
            case (.entry(let a, let b), .entry(let c, let d)): a == c && b == d
            case (.filter(let a), .filter(let b)): a == b
            case (.identity(let a), .identity(let b)): a == b
            case (.none, .none): true
            case (.other(let a), .other(let b)): a == b
            default: false
            }
        }
    }
    public var content: Content {
        guard let value else { return .none }
        return (try? Self.parse(name, value)) ?? .other(value)
    }

    private static func parse(_ name: String?, _ value: Data) throws -> Content? {
        if name == "proxied-authorization" { return .identity(String(decoding: value, as: UTF8.self)) }
        guard let name else { return nil }
        let element = try ASN1Element.parse(value)
        if name == "assertion" { return .filter(try LDAPFilter(element)) }
        let parts = try element.children()
        func number(_ index: Int) throws -> Int {
            guard index < parts.count, let value = parts[index].signedIntValue.flatMap(Int.init(exactly:)) else {
                throw DecodingError.malformed("An LDAP control lacks a number")
            }
            return value
        }
        switch name {
        case "paged-results" where parts.count == 2: return .pagedResults(size: try number(0), cookie: parts[1].content)
        case "sd-flags", "extended-dn", "search-options": return .number(try number(0))
        case "sync-request":
            return .syncRequest(mode: try number(0), cookie: parts.dropFirst().first { $0.isUniversal(ASN1Element.tagOctetString) }?.content)
        case "sync-state" where parts.count >= 2: return .syncState(try number(0), entryID: parts[1].content)
        case "dirsync" where parts.count == 3:
            return .dirSync(flags: try number(0), limit: try number(1), cookie: parts[2].content)
        case "server-sort":
            return .sortKeys(
                try parts.map { key in
                    let fields = try key.children()
                    guard let first = fields.first else { throw DecodingError.malformed("An LDAP sort key is empty") }
                    return (
                        first.ldapText, fields.first { $0.isContextSpecific(0) }?.ldapText,
                        fields.first { $0.isContextSpecific(1) }?.content.first.map { $0 != 0 } ?? false
                    )
                })
        case "pre-read", "post-read":
            // A request lists attributes, and the response holds an entry.
            if element.isApplication(4), parts.count >= 2 {
                return .entry(name: parts[0].ldapText, try parts[1].children().map(LDAPAttribute.init))
            }
            return .attributes(parts.map(\.ldapText))
        default: return nil
        }
    }

    static func list(_ element: ASN1Element) -> [LDAPControl] {
        ((try? element.children()) ?? []).compactMap { item in
            guard let parts = try? item.children(), let first = parts.first else { return nil }
            return LDAPControl(
                oid: first.ldapText, isCritical: parts.dropFirst().first?.booleanValue ?? false,
                value: parts.dropFirst().first { $0.isUniversal(ASN1Element.tagOctetString) }?.content)
        }
    }
}

extension LDAPMessage {
    /// All fields of the operation, or `nil` if one breaks its format.
    public var body: LDAPBody? { try? Self.read(element) }

    /// A short name of an extended operation in common use.
    public static func extendedOperationName(_ oid: String) -> String? {
        [
            startTLSOID: "start-tls", "1.3.6.1.4.1.4203.1.11.1": "password-modify", "1.3.6.1.4.1.4203.1.11.3": "who-am-i",
            "1.3.6.1.1.8": "cancel", "1.3.6.1.4.1.1466.20036": "notice-of-disconnection",
            "1.3.6.1.4.1.4203.1.9.1.4": "sync-info", "1.2.840.113556.1.4.1781": "fast-bind",
            "1.3.6.1.1.21.1": "start-transaction", "1.3.6.1.1.21.3": "end-transaction",
        ][oid]
    }

    private static func read(_ data: Data) throws -> LDAPBody {
        let element = try ASN1Element.parse(data)
        // Three operations have only one value and no list.
        switch element.tagNumber {
        case 2: return .unbind
        case 10: return .delete(name: element.ldapText)
        case 16:
            guard (1...4).contains(element.content.count) else { throw DecodingError.malformed("An LDAP message number is too long") }
            return .abandon(messageID: element.content.reduce(0) { $0 << 8 | Int($1) })
        default: break
        }
        let parts = try element.children()
        func need(_ count: Int) throws {
            if parts.count < count { throw DecodingError.malformed("An LDAP operation lacks fields") }
        }
        func number(_ index: Int) throws -> Int {
            guard let value = parts[index].signedIntValue.flatMap(Int.init(exactly:)) else {
                throw DecodingError.malformed("An LDAP operation lacks a number")
            }
            return value
        }
        func value(_ tag: UInt64) -> ASN1Element? { parts.first { $0.isContextSpecific(tag) } }
        switch element.tagNumber {
        case 0:
            try need(3)
            let credentials: LDAPCredentials
            switch parts[2].tagNumber {
            case 0: credentials = .simple(parts[2].content)
            case 3:
                let fields = try parts[2].children()
                guard let first = fields.first else { throw DecodingError.malformed("An LDAP login lacks its mechanism") }
                credentials = .sasl(mechanism: first.ldapText, fields.count > 1 ? fields[1].content : nil)
            case let tag: credentials = .other(tag: tag, parts[2].content)
            }
            return .bind(version: try number(0), name: parts[1].ldapText, credentials)
        case 1: return .bindResult(try LDAPResult(parts[...]), serverCredentials: value(7)?.content)
        case 3:
            try need(8)
            guard let scope = LDAPSearch.Scope(rawValue: try number(1)) else {
                throw DecodingError.malformed("An LDAP search has an unknown scope")
            }
            return .search(
                LDAPSearch(
                    base: parts[0].ldapText, scope: scope, aliasHandling: try number(2), sizeLimit: try number(3),
                    timeLimit: try number(4), typesOnly: parts[5].booleanValue ?? false, filter: try LDAPFilter(parts[6]),
                    attributes: try parts[7].children().map(\.ldapText)))
        case 4:
            try need(2)
            return .entry(name: parts[0].ldapText, try parts[1].children().map(LDAPAttribute.init))
        case 5: return .searchResult(try LDAPResult(parts[...]))
        case 6:
            try need(2)
            return .modify(
                name: parts[0].ldapText,
                try parts[1].children().map { change in
                    let fields = try change.children()
                    guard fields.count == 2,
                        let kind = fields[0].signedIntValue.flatMap({ LDAPChange.Kind(rawValue: Int($0)) })
                    else { throw DecodingError.malformed("An LDAP change has an unknown kind") }
                    return LDAPChange(kind: kind, attribute: try LDAPAttribute(fields[1]))
                })
        case 7: return .modifyResult(try LDAPResult(parts[...]))
        case 8:
            try need(2)
            return .add(name: parts[0].ldapText, try parts[1].children().map(LDAPAttribute.init))
        case 9: return .addResult(try LDAPResult(parts[...]))
        case 11: return .deleteResult(try LDAPResult(parts[...]))
        case 12:
            try need(3)
            return .modifyName(
                name: parts[0].ldapText, newRDN: parts[1].ldapText, deletesOldRDN: parts[2].booleanValue ?? false,
                newSuperior: value(0)?.ldapText)
        case 13: return .modifyNameResult(try LDAPResult(parts[...]))
        case 14:
            try need(2)
            let pair = try parts[1].children()
            guard pair.count == 2 else { throw DecodingError.malformed("An LDAP comparison needs two parts") }
            return .compare(name: parts[0].ldapText, attribute: pair[0].ldapText, value: pair[1].content)
        case 15: return .compareResult(try LDAPResult(parts[...]))
        case 19: return .reference(parts.map(\.ldapText))
        case 23: return .extended(oid: value(0)?.ldapText ?? "", value: value(1)?.content)
        case 24:
            return .extendedResult(try LDAPResult(parts[...]), oid: value(10)?.ldapText, value: value(11)?.content)
        case 25: return .intermediate(oid: value(0)?.ldapText, value: value(1)?.content)
        default: throw DecodingError.malformed("An unknown LDAP operation")
        }
    }
}

/// A message under the protection that a SASL login agreed on (RFC 4422 §3.7).
public struct SASLProtectedMessage: Sendable, Equatable {
    /// The token of the mechanism. For Kerberos see ``GSSWrapToken``.
    public let token: Data
    public var bytesConsumed: Int { 4 + token.count }

    public static func parse(_ data: Data, maximumLength: Int = 1 << 24) -> SASLProtectedMessage? {
        var reader = ByteReader(data)
        guard let length = try? reader.readUInt32(), length > 0, length <= maximumLength,
            let token = try? reader.readBytes(Int(length))
        else { return nil }
        return SASLProtectedMessage(token: token)
    }
}

/// The header of a Kerberos token that wraps a message (RFC 4121 §4.2.6.2).
public struct GSSWrapToken: Sendable, Equatable {
    public let isFromAcceptor: Bool
    /// Whether ``payload`` is encrypted, or only signed.
    public let isSealed: Bool
    /// Whether the key is the one that the service chose, and not that of the client.
    public let usesServerKey: Bool
    public let extraCount: UInt16
    public let rotation: UInt16
    public let sequenceNumber: UInt64
    public let payload: Data

    public init?(_ data: Data) {
        var reader = ByteReader(data)
        guard (try? reader.readUInt16()) == 0x0504, let flags = try? reader.readUInt8(), (try? reader.readUInt8()) == 0xff,
            let extra = try? reader.readUInt16(), let rotation = try? reader.readUInt16(),
            let sequence = try? reader.readUInt64()
        else { return nil }
        isFromAcceptor = flags & 1 != 0
        isSealed = flags & 2 != 0
        usesServerKey = flags & 4 != 0
        extraCount = extra
        self.rotation = rotation
        sequenceNumber = sequence
        payload = reader.readRemaining()
    }

    /// The message without its checksum, or `nil` if it is sealed.
    public var signedMessage: Data? {
        guard !isSealed, payload.count >= Int(extraCount) else { return nil }
        return unrotated.dropLast(Int(extraCount))
    }

    /// The payload in its real order. The sender moved the last bytes to the front (§4.2.5).
    var unrotated: Data {
        let moved = payload.isEmpty ? 0 : Int(rotation) % payload.count
        return moved == 0 ? payload : Data(payload.dropFirst(moved) + payload.prefix(moved))
    }
}

extension ASN1Element {
    /// The content as UTF-8, whatever the type of the element.
    fileprivate var ldapText: String { String(decoding: content, as: UTF8.self) }
}
