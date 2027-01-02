import Foundation

// MARK: - SNMP versions 1, 2c and 3 (RFC 1157, RFC 3416, RFC 3412 and RFC 3414)

/// One message of SNMP. A datagram on UDP port 161 or 162 holds exactly one.
///
/// Only the header and the structure are required to be valid. A message of version 3 can be
/// encrypted, and then shows only who sent it.
public struct SNMPMessage: Sendable, Hashable {
    public enum Version: Int, Sendable, Hashable {
        case v1 = 0
        case v2c = 1
        case v3 = 3
        /// `1`, `2c` or `3`.
        public var name: String { self == .v1 ? "1" : self == .v2c ? "2c" : "3" }
    }

    /// The header of version 3.
    public struct Security: Sendable, Hashable {
        /// Requests and their answers have the same one.
        public let messageID: Int
        public let maximumSize: Int
        public let isAuthenticated, isEncrypted, isReportable: Bool
        /// 3 for the security model with users.
        public let model: Int
        /// Of the engine that answers requests and sends traps. Empty while a client asks for it.
        /// `nil` with another model.
        public let engineID: Data?
        public let engineBoots, engineTime: Int?
        public let userName: String?
    }

    public enum Body: Sendable, Hashable {
        case pdu(SNMPPDU)
        /// What only the key of the user opens.
        case encrypted(Data)
    }

    public let version: Version
    /// What works as the password of versions 1 and 2c. `nil` in version 3.
    public let community: Data?
    public let security: Security?
    /// The engine and the context that version 3 asks about, unless they are encrypted.
    public let contextEngineID: Data?
    public let contextName: String?
    public let body: Body

    public var pdu: SNMPPDU? { if case .pdu(let pdu) = body { pdu } else { nil } }

    /// Whether bytes can be the start of a message: a sequence that begins with a version.
    public static func looksLikeSNMP(_ data: Data) -> Bool {
        guard data.count >= 8, data[data.startIndex] == 0x30 else { return false }
        let first = data[data.startIndex + 1]
        let start = data.startIndex + 2 + (first & 0x80 == 0 ? 0 : Int(first & 0x7F))
        guard start + 3 <= data.endIndex, data[start] == 2 else { return false }
        // The version can have leading zeros.
        let size = Int(data[start + 1])
        guard (1...4).contains(size), start + 2 + size < data.endIndex else { return false }
        let digits = data[(start + 2)..<(start + 2 + size)]
        guard digits.dropLast().allSatisfy({ $0 == 0 }) else { return false }
        switch digits.last {
        case 0, 1: return data[start + 2 + size] == 4
        case 3: return data[start + 2 + size] == 0x30
        default: return false
        }
    }

    /// `nil` for bytes that are not a whole message.
    public static func parse(_ data: Data) -> SNMPMessage? {
        guard looksLikeSNMP(data) else { return nil }
        return try? SNMPMessage(data)
    }

    private init?(_ data: Data) throws {
        let fields = try ASN1Element.parse(data).children()
        guard fields.count >= 3, let version = fields[0].integer.flatMap(Version.init) else { return nil }
        self.version = version
        guard version == .v3 else {
            guard let community = fields[1].octets, let pdu = try SNMPPDU(fields[2], version) else { return nil }
            self.community = community
            (security, contextEngineID, contextName) = (nil, nil, nil)
            body = .pdu(pdu)
            return
        }
        community = nil
        let header = try fields[1].children()
        guard fields.count >= 4, header.count >= 4, let id = header[0].integer, let size = header[1].integer,
            let flags = header[2].octets?.first, let model = header[3].integer, let parameters = fields[2].octets
        else { return nil }
        // The user model has its own sequence inside the octets.
        let user = model == 3 ? try ASN1Element.parse(parameters).children() : []
        func text(_ index: Int) -> String? {
            user.count > index ? user[index].octets.map { String(decoding: $0, as: UTF8.self) } : nil
        }
        security = Security(
            messageID: id, maximumSize: size, isAuthenticated: flags & 1 != 0, isEncrypted: flags & 2 != 0,
            isReportable: flags & 4 != 0, model: model, engineID: user.first?.octets,
            engineBoots: user.count > 1 ? user[1].integer : nil, engineTime: user.count > 2 ? user[2].integer : nil,
            userName: text(3))
        if let sealed = fields[3].octets {
            (contextEngineID, contextName) = (nil, nil)
            body = .encrypted(sealed)
            return
        }
        let scoped = try fields[3].children()
        guard scoped.count >= 3, let engine = scoped[0].octets, let name = scoped[1].octets,
            let pdu = try SNMPPDU(scoped[2], version)
        else { return nil }
        contextEngineID = engine
        contextName = String(decoding: name, as: UTF8.self)
        body = .pdu(pdu)
    }
}

/// What a message of SNMP asks, answers or tells.
public struct SNMPPDU: Sendable, Hashable {
    public enum Kind: UInt8, Sendable, Hashable, CaseIterable {
        case get = 0, getNext, response, set
        /// Of version 1 only.
        case trapV1
        case getBulk, inform, trap, report

        /// The name in the standard.
        public var name: String {
            switch self {
            case .get: "GetRequest"
            case .getNext: "GetNextRequest"
            case .response: "Response"
            case .set: "SetRequest"
            case .trapV1: "Trap"
            case .getBulk: "GetBulkRequest"
            case .inform: "InformRequest"
            case .trap: "SNMPv2-Trap"
            case .report: "Report"
            }
        }
        /// Whether a response follows.
        public var isRequest: Bool {
            switch self {
            case .get, .getNext, .set, .getBulk, .inform: true
            case .response, .trapV1, .trap, .report: false
            }
        }
    }

    public struct Binding: Sendable, Hashable {
        /// Such as `1.3.6.1.2.1.1.1.0`.
        public let name: String
        public let value: SNMPValue
    }

    /// What a trap of version 1 has in place of a request number.
    public struct Trap: Sendable, Hashable {
        public let enterprise: String
        /// `nil` if it is not an IPv4 address.
        public let agent: IPv4Address?
        public let generic, specific: Int
        /// Hundredths of a second since the agent started.
        public let uptime: UInt64

        /// `nil` for the traps that only an enterprise knows.
        public var name: String? {
            let names = ["coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss"]
            return names.indices.contains(generic) ? names[generic] : nil
        }
    }

    public let kind: Kind
    /// Zero for a trap of version 1.
    public let requestID: Int
    /// Of a response. Zero in a request.
    public let errorStatus, errorIndex: Int
    /// Of a bulk request.
    public let nonRepeaters, maxRepetitions: Int
    public let trap: Trap?
    public let bindings: [Binding]

    /// The name of ``errorStatus`` (RFC 3416 §3), or its number.
    public var errorName: String {
        let names = [
            "noError", "tooBig", "noSuchName", "badValue", "readOnly", "genErr", "noAccess", "wrongType", "wrongLength",
            "wrongEncoding", "wrongValue", "noCreation", "inconsistentValue", "resourceUnavailable", "commitFailed",
            "undoFailed", "authorizationError", "notWritable", "inconsistentName",
        ]
        return names.indices.contains(errorStatus) ? names[errorStatus] : "error-\(errorStatus)"
    }

    init?(_ element: ASN1Element, _ version: SNMPMessage.Version) throws {
        guard element.elementClass == .contextSpecific, element.isConstructed,
            let kind = UInt8(exactly: element.tagNumber).flatMap(Kind.init),
            version == .v1 ? kind.rawValue <= 4 : kind != .trapV1
        else { return nil }
        self.kind = kind
        let fields = try element.children()
        let numbers: [Int]
        if kind == .trapV1 {
            guard fields.count >= 6, let enterprise = fields[0].oidValue, fields[1].isApplication(0),
                let generic = fields[2].integer, let specific = fields[3].integer, let uptime = fields[4].unsigned
            else { return nil }
            trap = Trap(
                enterprise: enterprise, agent: IPv4Address(fields[1].content), generic: generic, specific: specific,
                uptime: uptime)
            numbers = [0, 0, 0]
        } else {
            guard fields.count >= 4 else { return nil }
            numbers = fields.prefix(3).compactMap(\.integer)
            guard numbers.count == 3 else { return nil }
            trap = nil
        }
        let isBulk = kind == .getBulk
        requestID = numbers[0]
        (errorStatus, errorIndex) = isBulk ? (0, 0) : (numbers[1], numbers[2])
        (nonRepeaters, maxRepetitions) = isBulk ? (numbers[1], numbers[2]) : (0, 0)
        let list = fields[kind == .trapV1 ? 5 : 3]
        guard list.isUniversal(ASN1Element.tagSequence) else { return nil }
        bindings = try list.children().map { binding in
            let pair = try binding.children()
            guard pair.count >= 2, let name = pair[0].oidValue else {
                throw DecodingError.malformed("SNMP binding")
            }
            return Binding(name: name, value: SNMPValue(pair[1]))
        }
    }
}

/// The value of a binding (RFC 3416 §3 and RFC 2578 §7.1).
public enum SNMPValue: Sendable, Hashable {
    /// A request names its bindings with this.
    case null
    case integer(Int)
    case octets(Data)
    case object(String)
    case address(IPv4Address)
    case counter(UInt64)
    case gauge(UInt64)
    /// Hundredths of a second.
    case ticks(UInt64)
    case opaque(Data)
    case counter64(UInt64)
    case noSuchObject, noSuchInstance, endOfView
    /// Anything else, with the first byte of its encoding.
    case other(tag: UInt8, Data)

    init(_ element: ASN1Element) {
        func number(_ make: (UInt64) -> SNMPValue) -> SNMPValue? { element.unsigned.map(make) }
        let value: SNMPValue? =
            switch (element.elementClass, element.tagNumber) {
            case (.universal, ASN1Element.tagNull): .null
            case (.universal, ASN1Element.tagInteger): element.integer.map(Self.integer)
            case (.universal, ASN1Element.tagOctetString): .octets(element.content)
            case (.universal, ASN1Element.tagObjectIdentifier): element.oidValue.map(Self.object)
            case (.application, 0): IPv4Address(element.content).map(Self.address)
            case (.application, 1): number(Self.counter)
            case (.application, 2): number(Self.gauge)
            case (.application, 3): number(Self.ticks)
            case (.application, 4): .opaque(element.content)
            case (.application, 6): number(Self.counter64)
            case (.contextSpecific, 0): .noSuchObject
            case (.contextSpecific, 1): .noSuchInstance
            case (.contextSpecific, 2): .endOfView
            default: nil
            }
        self = value ?? .other(tag: element.raw.first ?? 0, element.content)
    }
}

extension ASN1Element {
    fileprivate var integer: Int? { isUniversal(Self.tagInteger) ? signedIntValue.flatMap { Int(exactly: $0) } : nil }
    fileprivate var octets: Data? { isUniversal(Self.tagOctetString) ? content : nil }
    /// A counter or a time. Some agents leave out the zero before a large one.
    fileprivate var unsigned: UInt64? {
        let digits = content.drop { $0 == 0 }
        guard !content.isEmpty, digits.count <= 8 else { return nil }
        return digits.reduce(0) { $0 << 8 | UInt64($1) }
    }
}
