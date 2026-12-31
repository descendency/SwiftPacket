import Foundation

/// The name of a user or a service (RFC 4120 §6.2).
public struct KerberosName: Sendable, Hashable, CustomStringConvertible {
    /// 1 for a user, 2 and 3 for a service, and 10 for an address such as `alice@example.test`.
    public let type: Int32
    public let parts: [String]
    public var description: String { parts.joined(separator: "/") }

    init(_ element: ASN1Element) throws {
        let fields = try KerberosFields(element)
        type = try fields.number(0)
        parts = try fields.need(1).children().compactMap(\.stringValue)
    }
}

/// Encrypted bytes and what is known about their key.
public struct KerberosEncryptedData: Sendable, Equatable {
    public let encryptionType: Int32
    public let keyVersion: UInt32?
    public let data: Data

    init(_ element: ASN1Element) throws {
        let fields = try KerberosFields(element)
        encryptionType = try fields.number(0)
        keyVersion = fields[1]?.signedIntValue.map(UInt32.init(truncatingIfNeeded:))
        data = try fields.need(2).content
    }
}

public struct KerberosTicket: Sendable, Equatable {
    public let realm: String
    public let service: KerberosName
    public let encrypted: KerberosEncryptedData

    init(_ element: ASN1Element) throws {
        guard element.isApplication(1), let list = try element.children().first else {
            throw DecodingError.malformed("Not a Kerberos ticket")
        }
        let fields = try KerberosFields(list)
        realm = try fields.text(1)
        service = try KerberosName(fields.need(2))
        encrypted = try KerberosEncryptedData(fields.need(3))
    }
}

/// What a client asks for (RFC 4120 §5.4.1).
public struct KerberosOptions: OptionSet, Sendable, Hashable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    public static let forwardable = KerberosOptions(rawValue: 1 << 30)
    public static let forwarded = KerberosOptions(rawValue: 1 << 29)
    public static let proxiable = KerberosOptions(rawValue: 1 << 28)
    public static let proxy = KerberosOptions(rawValue: 1 << 27)
    public static let allowPostdate = KerberosOptions(rawValue: 1 << 26)
    public static let postdated = KerberosOptions(rawValue: 1 << 25)
    public static let renewable = KerberosOptions(rawValue: 1 << 23)
    /// The client's name is in the additional ticket (MS-SFU).
    public static let additionalTicketName = KerberosOptions(rawValue: 1 << 17)
    public static let canonicalize = KerberosOptions(rawValue: 1 << 16)
    public static let anonymous = KerberosOptions(rawValue: 1 << 15)
    public static let disableTransitedCheck = KerberosOptions(rawValue: 1 << 5)
    public static let renewableOK = KerberosOptions(rawValue: 1 << 4)
    public static let sessionKeyTicket = KerberosOptions(rawValue: 1 << 3)
    public static let renew = KerberosOptions(rawValue: 1 << 1)
    public static let validate = KerberosOptions(rawValue: 1)

    private static let list: [(KerberosOptions, String)] = [
        (.forwardable, "forwardable"), (.forwarded, "forwarded"), (.proxiable, "proxiable"), (.proxy, "proxy"),
        (.allowPostdate, "allow-postdate"), (.postdated, "postdated"), (.renewable, "renewable"),
        (.additionalTicketName, "cname-in-addl-tkt"), (.canonicalize, "canonicalize"), (.anonymous, "request-anonymous"),
        (.disableTransitedCheck, "disable-transited-check"), (.renewableOK, "renewable-ok"),
        (.sessionKeyTicket, "enc-tkt-in-skey"), (.renew, "renew"), (.validate, "validate"),
    ]
    /// The names in the specifications.
    public var names: [String] { Self.list.filter { contains($0.0) }.map(\.1) }
}

public struct KerberosAddress: Sendable, Equatable {
    /// 2 for IPv4, 24 for IPv6 and 20 for a NetBIOS name.
    public let type: Int32
    public let bytes: Data
    public var description: String? {
        var reader = ByteReader(bytes)
        switch (type, bytes.count) {
        case (2, 4): return (try? reader.readUInt32()).map { IPv4Address(rawValue: $0).description }
        case (24, 16):
            guard let high = try? reader.readUInt64(), let low = try? reader.readUInt64() else { return nil }
            return IPv6Address(high: high, low: low).description
        case (20, _): return String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespaces)
        default: return nil
        }
    }
}

/// A proof, a hint or an extension in a message (RFC 4120 §5.2.7).
public struct KerberosPreauthentication: Sendable, Equatable {
    public let type: Int32
    public let value: Data

    private static let names: [Int32: String] = [
        1: "pa-tgs-req", 2: "enc-timestamp", 3: "pw-salt", 11: "etype-info", 16: "pk-as-req", 17: "pk-as-rep",
        19: "etype-info2", 128: "pac-request", 129: "for-user", 130: "for-x509-user", 133: "fx-cookie", 136: "fx-fast",
        137: "fx-error", 138: "encrypted-challenge", 149: "req-enc-pa-rep", 150: "as-freshness", 151: "spake",
        165: "supported-enctypes", 167: "pac-options",
    ]
    /// The registered name, in lower case and without its prefix.
    public var name: String? { Self.names[type] }

    public struct Hint: Sendable, Equatable {
        public let encryptionType: Int32
        public let salt: String?
    }
    public enum Content: Sendable, Equatable {
        /// The proof that comes with a ticket.
        case request(KerberosApplicationRequest)
        case encrypted(KerberosEncryptedData)
        case salt(String)
        /// The ciphers of a password, the preferred one first.
        case hints([Hint])
        case wantsAuthorizationData(Bool)
        case user(KerberosName, realm: String, package: String)
        /// Bits as in the `msDS-SupportedEncryptionTypes` attribute.
        case supportedTypes(UInt32)
        /// Bit 31 for claims, 30 for branches and 28 for delegation by the resource.
        case options(UInt32)
        /// A request under the protection of another key, with the kind of that key if it is here.
        case armored(armorType: Int32?, KerberosEncryptedData)
        case cookie(Data)
        /// A hint without a value: the server accepts this kind.
        case empty
        case other(Data)
    }
    public var content: Content { value.isEmpty ? .empty : (try? parse()) ?? .other(value) }

    private func parse() throws -> Content? {
        switch type {
        case 1: return .request(try KerberosApplicationRequest(ASN1Element.parse(value)))
        case 2, 138: return .encrypted(try KerberosEncryptedData(ASN1Element.parse(value)))
        case 3: return .salt(String(decoding: value, as: UTF8.self))
        case 11, 19:
            return .hints(
                try ASN1Element.parse(value).children().map {
                    let fields = try KerberosFields($0)
                    return Hint(encryptionType: try fields.number(0), salt: fields[1].map { String(decoding: $0.content, as: UTF8.self) })
                })
        case 128: return try KerberosFields(ASN1Element.parse(value))[0]?.booleanValue.map(Content.wantsAuthorizationData)
        case 129:
            let fields = try KerberosFields(ASN1Element.parse(value))
            return .user(try KerberosName(fields.need(0)), realm: try fields.text(1), package: try fields.text(3))
        case 133: return .cookie(value)
        case 136:
            // Both directions have a choice with one member around their fields.
            guard let list = try ASN1Element.parse(value).children().first else { return nil }
            let fields = try KerberosFields(list)
            if let request = fields[2] {
                return .armored(
                    armorType: try fields[0].map { try KerberosFields($0).number(0) }, try KerberosEncryptedData(request))
            }
            return .armored(armorType: nil, try KerberosEncryptedData(fields.need(0)))
        case 165:
            var reader = ByteReader(value)
            return .supportedTypes(try reader.readUInt32LE())
        case 167: return .options(try KerberosFields(ASN1Element.parse(value)).flags(0))
        default: return nil
        }
    }

    static func list(_ element: ASN1Element) throws -> [KerberosPreauthentication] {
        try element.children().map {
            let fields = try KerberosFields($0)
            return KerberosPreauthentication(type: try fields.number(1), value: try fields.need(2).content)
        }
    }
}

/// A ticket for a service with the proof that the client knows its key (RFC 4120 §5.5.1).
public struct KerberosApplicationRequest: Sendable, Equatable {
    public let ticket: KerberosTicket
    /// The service must prove its own identity too.
    public let isMutual: Bool
    /// The ticket is encrypted with the session key of another ticket.
    public let usesSessionKey: Bool
    public let authenticator: KerberosEncryptedData

    init(_ element: ASN1Element) throws {
        guard element.isApplication(14), let list = try element.children().first else {
            throw DecodingError.malformed("Not a Kerberos request to a service")
        }
        let fields = try KerberosFields(list)
        let options = try fields.flags(2)
        isMutual = options & 1 << 29 != 0
        usesSessionKey = options & 1 << 30 != 0
        ticket = try KerberosTicket(fields.need(3))
        authenticator = try KerberosEncryptedData(fields.need(4))
    }
}

/// Every field of a Kerberos message. See ``KerberosMessage/contents``.
public enum KerberosContents: Sendable, Equatable {
    /// A request to a key distribution center, for a login or for the ticket of a service.
    public struct Request: Sendable, Equatable {
        public let preauthentication: [KerberosPreauthentication]
        public let options: KerberosOptions
        public let client: KerberosName?
        public let realm: String
        public let service: KerberosName?
        /// When the ticket shall end, in the form `YYYYMMDDhhmmssZ`.
        public let until: String
        public let nonce: UInt32
        public let encryptionTypes: [Int32]
        public let addresses: [KerberosAddress]
        public let additionalTickets: [KerberosTicket]
    }
    public struct Reply: Sendable, Equatable {
        public let preauthentication: [KerberosPreauthentication]
        public let realm: String
        public let client: KerberosName
        public let ticket: KerberosTicket
        /// The part that only the client can read.
        public let encrypted: KerberosEncryptedData
    }
    public struct Failure: Sendable, Equatable {
        public let code: Int32
        public let serverTime: String
        public let client: KerberosName?
        public let realm: String
        public let service: KerberosName
        public let text: String?
        public let data: Data?
        /// What the client may prove itself with, if the data holds that.
        public let preauthentication: [KerberosPreauthentication]
    }

    case request(Request)
    case reply(Reply)
    case application(KerberosApplicationRequest)
    case applicationReply(KerberosEncryptedData)
    case failure(Failure)
}

/// The fields of a sequence by their number.
struct KerberosFields {
    private let fields: [ASN1Element]
    init(_ element: ASN1Element) throws { fields = try element.children() }

    subscript(_ tag: UInt64) -> ASN1Element? {
        guard let field = fields.first(where: { $0.isContextSpecific(tag) }) else { return nil }
        return try? field.children().first
    }
    func need(_ tag: UInt64) throws -> ASN1Element {
        guard let value = self[tag] else { throw DecodingError.malformed("A Kerberos message lacks a field") }
        return value
    }
    func text(_ tag: UInt64) throws -> String { { $0.stringValue ?? String(decoding: $0.content, as: UTF8.self) }(try need(tag)) }
    func number(_ tag: UInt64) throws -> Int32 {
        guard let value = try need(tag).signedIntValue.flatMap(Int32.init(exactly:)) else {
            throw DecodingError.malformed("A Kerberos message lacks a number")
        }
        return value
    }
    /// The first 32 bits of a bit string, bit 0 highest.
    func flags(_ tag: UInt64) throws -> UInt32 {
        var reader = ByteReader(try need(tag).content)
        try reader.skip(1)
        return try reader.readUInt32()
    }
}

extension KerberosMessage {
    /// Every field, or `nil` if one breaks its format or the message is of a kind without a public body.
    public var contents: KerberosContents? { try? readContents() }

    /// Reads the token of a login through SMB, LDAP or HTTP, which starts with the name of the mechanism
    /// (RFC 4121 §4.1).
    public static func parse(token: Data) -> KerberosMessage? {
        guard let outer = try? ASN1Element.parse(token), outer.isApplication(0),
            let name = try? ASN1Element.parse(outer.content),
            name.oidValue == "1.2.840.113554.1.2.2", outer.content.count > name.raw.count + 2
        else { return nil }
        return parse(outer.content.dropFirst(name.raw.count + 2))
    }

    private func readContents() throws -> KerberosContents? {
        let element = try ASN1Element.parse(bytes)
        guard let list = try element.children().first else { return nil }
        let fields = try KerberosFields(list)
        switch messageType {
        case .asReq, .tgsReq:
            let body = try KerberosFields(fields.need(4))
            return .request(
                .init(
                    preauthentication: try fields[3].map(KerberosPreauthentication.list) ?? [],
                    options: KerberosOptions(rawValue: try body.flags(0)), client: try body[1].map(KerberosName.init),
                    realm: try body.text(2), service: try body[3].map(KerberosName.init), until: try body.text(5),
                    nonce: UInt32(truncatingIfNeeded: try body.need(7).signedIntValue ?? 0),
                    encryptionTypes: try body.need(8).children().compactMap { child -> Int32? in
                        child.signedIntValue.flatMap { Int32(exactly: $0) }
                    },
                    addresses: try body[9]?.children().map { child -> KerberosAddress in
                        let fields = try KerberosFields(child)
                        return KerberosAddress(type: try fields.number(0), bytes: try fields.need(1).content)
                    } ?? [],
                    additionalTickets: try body[11]?.children().map(KerberosTicket.init) ?? []))
        case .asRep, .tgsRep:
            return .reply(
                .init(
                    preauthentication: try fields[2].map(KerberosPreauthentication.list) ?? [], realm: try fields.text(3),
                    client: try KerberosName(fields.need(4)), ticket: try KerberosTicket(fields.need(5)),
                    encrypted: try KerberosEncryptedData(fields.need(6))))
        case .apReq: return .application(try KerberosApplicationRequest(element))
        case .apRep: return .applicationReply(try KerberosEncryptedData(fields.need(2)))
        case .krbError:
            let data = fields[12]?.content
            // Other errors have data of their own.
            let methods = data.flatMap { data in try? KerberosPreauthentication.list(ASN1Element.parse(data)) }
            return .failure(
                .init(
                    code: try fields.number(6), serverTime: try fields.text(4), client: try fields[8].map(KerberosName.init),
                    realm: try fields.text(9), service: try KerberosName(fields.need(10)), text: fields[11]?.stringValue,
                    data: data, preauthentication: methods ?? []))
        case .krbSafe, .krbPriv, .krbCred: return nil
        }
    }
}
