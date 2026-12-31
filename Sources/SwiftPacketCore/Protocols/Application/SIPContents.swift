import Foundation

/// An address in a field of SIP, such as `"Alice" <sip:alice@example.com>;tag=1` (RFC 3261 §20.10).
public struct SIPAddress: Sendable, Hashable {
    public let name: String?
    /// The address, or `*` for all contacts.
    public let uri: String
    /// Those behind the address, with their names in lower case. Flags have an empty value.
    public let parameters: [String: String]
    public var tag: String? { parameters["tag"] }

    /// The part of the address before the host, without a password.
    public var user: String? {
        let rest = uri.drop { $0 != ":" }.dropFirst().prefix { $0 != ";" && $0 != "?" }
        guard let at = rest.lastIndex(of: "@") else { return uri.lowercased().hasPrefix("tel:") ? String(rest) : nil }
        return String(rest[..<at].prefix { $0 != ":" })
    }
    public var host: String? {
        guard !uri.lowercased().hasPrefix("tel:") else { return nil }
        let rest = uri.drop { $0 != ":" }.dropFirst().prefix { $0 != ";" && $0 != "?" }
        let host = rest.lastIndex(of: "@").map { rest[rest.index(after: $0)...] } ?? rest
        if host.hasPrefix("[") { return host.firstIndex(of: "]").map { String(host[...$0]) } }
        return host.isEmpty ? nil : String(host.prefix { $0 != ":" })
    }

    public init?(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespaces)
        var rest: Substring
        // Brackets inside a quoted name do not count.
        var isQuoted = false
        let open = text.indices.first { index in
            if text[index] == "\"" { isQuoted.toggle() }
            return text[index] == "<" && !isQuoted
        }
        if let open {
            guard let close = text[open...].firstIndex(of: ">") else { return nil }
            let before = MIMEValue.unquoted(text[..<open].trimmingCharacters(in: .whitespaces))
            name = before.isEmpty ? nil : before
            uri = String(text[text.index(after: open)..<close])
            rest = text[text.index(after: close)...]
        } else {
            // Without brackets, all parameters belong to the field.
            name = nil
            uri = String(text.prefix { $0 != ";" })
            rest = text.dropFirst(uri.count)
        }
        guard !uri.isEmpty else { return nil }
        if rest.first == ";" { rest.removeFirst() }
        parameters = Self.parameters(String(rest))
    }

    public static func parseList(_ text: String) -> [SIPAddress] {
        // A comma inside brackets belongs to the address.
        var (items, isInner) = ([String](), false)
        for part in MIMEValue.split(text, at: ",") {
            if isInner { items[items.count - 1] += "," + part } else { items.append(part) }
            for character in part {
                if character == "<" { isInner = true }
                if character == ">" { isInner = false }
            }
        }
        return items.compactMap(SIPAddress.init)
    }

    static func parameters(_ text: String) -> [String: String] {
        MIMEValue.split(text, at: ";").reduce(into: [:]) {
            let pair = $1.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if let name = pair.first, !name.isEmpty { $0[name.lowercased()] = pair.count > 1 ? MIMEValue.unquoted(pair[1]) : "" }
        }
    }
}

/// One hop that a SIP message took (RFC 3261 §20.42).
public struct SIPVia: Sendable, Hashable {
    /// Such as `UDP`.
    public let transport: String
    public let host: String
    public let port: UInt16?
    public let parameters: [String: String]
    /// Names the transaction.
    public var branch: String? { parameters["branch"] }

    init?(_ text: String) {
        let halves = MIMEValue.split(text, at: ";")
        let words = halves[0].split { $0 == " " || $0 == "\t" }
        guard words.count >= 2, let transport = words.dropLast().joined().split(separator: "/").last else { return nil }
        self.transport = transport.uppercased()
        let address = words[words.count - 1]
        let afterHost = address.hasPrefix("[") ? address.firstIndex(of: "]").map { address.index(after: $0) } ?? address.endIndex
            : address.firstIndex(of: ":") ?? address.endIndex
        host = String(address[..<afterHost])
        port = UInt16(address[afterHost...].dropFirst())
        parameters = SIPAddress.parameters(halves.dropFirst().joined(separator: ";"))
    }
}

/// A key that a phone sends in an INFO request.
public struct SIPKeyPress: Sendable, Hashable {
    public let signal: String
    public let durationMilliseconds: Int?
}

/// What waits in the mailbox of a user (RFC 3842).
public struct SIPMessageSummary: Sendable, Hashable {
    public let isWaiting: Bool
    public let account: String?
    /// New and old messages by their class, such as `voice-message`.
    public let counts: [String: Counts]
    public struct Counts: Sendable, Hashable {
        public let new, old: Int
        /// Those of the counts above that are urgent.
        public let urgentNew, urgentOld: Int?
    }
}

/// The first byte of a message of ISDN telephone networks, which SIP may carry (Q.763 §4.3).
public enum ISUPMessageName {
    public static func name(_ type: UInt8) -> String? {
        let names: [UInt8: String] = [
            1: "initial address", 2: "subsequent address", 3: "information request", 4: "information", 5: "continuity",
            6: "address complete", 7: "connect", 8: "forward transfer", 9: "answer", 12: "release", 13: "suspend", 14: "resume",
            16: "release complete", 17: "continuity check request", 18: "reset circuit", 19: "blocking", 20: "unblocking",
            21: "blocking acknowledgement", 22: "unblocking acknowledgement", 23: "circuit group reset",
            24: "circuit group blocking", 25: "circuit group unblocking", 26: "circuit group blocking acknowledgement",
            27: "circuit group unblocking acknowledgement", 31: "facility request", 32: "facility accepted", 33: "facility reject",
            36: "loop back acknowledgement", 40: "pass along", 41: "circuit group reset acknowledgement",
            42: "circuit group query", 43: "circuit group query response", 44: "call progress", 45: "user-to-user information",
            46: "unequipped circuit identification code", 47: "confusion", 48: "overload", 49: "charge information",
            50: "network resource management", 51: "facility", 52: "user part test", 53: "user part available",
            54: "identification request", 55: "identification response", 56: "segmentation",
        ]
        return names[type]
    }
}

extension SIP {
    /// What a REGISTER request asks for (RFC 3261 §10.2).
    public enum Registration: Sendable, Hashable {
        /// The list of all contacts.
        case query
        /// New contacts, or a longer life for known ones.
        case bindings([SIPAddress])
        /// The end of these contacts. The address is `*` for all.
        case removal([SIPAddress])
    }

    /// The number of the request and its method.
    public var sequence: (number: UInt32, method: String)? {
        guard let words = header("CSeq")?.split(separator: " "), words.count == 2, let number = UInt32(words[0]) else { return nil }
        return (number, String(words[1]))
    }
    public var fromAddress: SIPAddress? { from.flatMap(SIPAddress.init) }
    public var toAddress: SIPAddress? { to.flatMap(SIPAddress.init) }
    /// The addresses of a field such as Contact, Route or Refer-To.
    public func addresses(_ name: String) -> [SIPAddress] { values(of: name).flatMap(SIPAddress.parseList) }
    public var contacts: [SIPAddress] { addresses("Contact") }
    /// The hops, with the latest first.
    public var vias: [SIPVia] { values(of: "Via").flatMap { MIMEValue.split($0, at: ",") }.compactMap(SIPVia.init) }
    public var expires: UInt32? { header("Expires").flatMap { UInt32($0) } }

    /// The credentials for the server, or for a proxy.
    public var credentials: [HTTPAuthentication] {
        (values(of: "Authorization") + values(of: "Proxy-Authorization")).compactMap(HTTPAuthentication.init)
    }
    /// What the server or a proxy asks for.
    public var challenges: [HTTPAuthentication] {
        (values(of: "WWW-Authenticate") + values(of: "Proxy-Authenticate")).flatMap(HTTPAuthentication.parseList)
    }

    /// The event package, such as `presence` (RFC 6665).
    public var event: MIMEValue? { header("Event").map(MIMEValue.init) }
    /// Such as `active` or `terminated`, with the reason.
    public var subscriptionState: MIMEValue? { header("Subscription-State").map(MIMEValue.init) }

    /// Nil unless this is a REGISTER request.
    public var registration: Registration? {
        guard case .request("REGISTER", _, _) = kind else { return nil }
        let contacts = contacts
        if contacts.isEmpty { return .query }
        let ended = contacts.filter { ($0.parameters["expires"].flatMap { UInt32($0) } ?? expires) == 0 }
        return ended.count == contacts.count ? .removal(ended) : .bindings(contacts)
    }

    /// The body with its type. It may have several parts.
    public var entity: MIMEEntity {
        let known = headers.filter { $0.name.equalsIgnoringASCIICase("c") }.map { HTTPHeader(name: "Content-Type", value: $0.value) }
        return MIMEEntity(headers: headers + known, body: body)
    }
    private func part(_ type: String) -> MIMEEntity? {
        body.isEmpty ? nil : entity.allParts.first { $0.contentType.value == type }
    }
    public var sessionDescription: SessionDescription? {
        part("application/sdp").flatMap { try? SessionDescription.parse($0.body) }
    }
    /// The first line of the message that a report about a transferred call holds (RFC 3420).
    public var fragment: Kind? {
        part("message/sipfrag").flatMap { try? SIPDecoder().decode($0.body).layer as? SIP }?.kind
    }
    public var keyPress: SIPKeyPress? {
        guard let part = part("application/dtmf-relay") else { return nil }
        let values = Self.pairs(part.body, "=")
        return values["signal"].map { SIPKeyPress(signal: $0, durationMilliseconds: values["duration"].flatMap { Int($0) }) }
    }
    public var messageSummary: SIPMessageSummary? {
        guard let part = part("application/simple-message-summary") else { return nil }
        var values = Self.pairs(part.body, ":")
        guard let state = values.removeValue(forKey: "messages-waiting") else { return nil }
        let account = values.removeValue(forKey: "message-account")
        return SIPMessageSummary(isWaiting: state.lowercased() == "yes", account: account, counts: values.compactMapValues { text in
            let numbers = text.split { !$0.isNumber }.compactMap { Int($0) }
            guard numbers.count >= 2 else { return nil }
            let hasUrgent = numbers.count >= 4
            return .init(
                new: numbers[0], old: numbers[1], urgentNew: hasUrgent ? numbers[2] : nil, urgentOld: hasUrgent ? numbers[3] : nil)
        })
    }
    /// Whether a person can be reached, by the names of the devices (PIDF, RFC 3863).
    public var presence: [String: Bool]? {
        guard let part = part("application/pidf+xml") else { return nil }
        let text = String(decoding: part.body, as: UTF8.self)
        // Only two elements matter, and their names may have a prefix.
        var (result, tuple): ([String: Bool], String?) = ([:], nil)
        for piece in text.split(separator: "<") {
            guard let end = piece.firstIndex(of: ">") else { continue }
            let name = piece[..<end].prefix { !$0.isWhitespace && $0 != "/" }.split(separator: ":").last
            if name == "tuple" {
                tuple = ["id=\"", "id='"].lazy.compactMap { mark in
                    piece.range(of: mark).map { String(piece[$0.upperBound...].prefix { $0 != "\"" && $0 != "'" }) }
                }.first
            } else if name == "basic", let tuple {
                result[tuple] = piece[piece.index(after: end)...].trimmingCharacters(in: .whitespacesAndNewlines) == "open"
            }
        }
        return result
    }
    /// The message for a telephone network (RFC 3204), and what its first byte means.
    public var telephoneMessage: (name: String?, bytes: Data)? {
        part("application/isup").map(\.body).map { ($0.first.flatMap(ISUPMessageName.name), $0) }
    }

    private static func pairs(_ data: Data, _ mark: Character) -> [String: String] {
        String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).reduce(into: [:]) {
            let pair = $1.split(separator: mark, maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if pair.count == 2 { $0[pair[0].lowercased()] = pair[1] }
        }
    }
}
