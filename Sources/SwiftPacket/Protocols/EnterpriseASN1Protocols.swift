import Foundation

// MARK: - Kerberos v5 (RFC 4120 — SP-32)

/// Kerberos v5 ASN.1 APPLICATION message types (RFC 4120 §5.10).
public enum KerberosMessageType: UInt64, Sendable, Hashable {
    case asReq = 10
    case asRep = 11
    case tgsReq = 12
    case tgsRep = 13
    case apReq = 14
    case apRep = 15
    case krbSafe = 20
    case krbPriv = 21
    case krbCred = 22
    case krbError = 30
}

/// A statelessly parsed Kerberos v5 message (RFC 4120) reusing SwiftPacket's
/// DER `ASN1Element` parser.
///
/// Accepts raw UDP Kerberos datagrams (starting directly with an APPLICATION
/// tag such as `0x6A` for AS-REQ) as well as TCP-framed Kerberos messages
/// prefixed with a 4-byte big-endian record mark length.
public struct KerberosMessage: Sendable, Equatable {
    /// Kerberos protocol version (`pvno`, normally 5).
    public let version: Int
    /// ASN.1 message type (`msg-type` / APPLICATION tag number).
    public let messageType: KerberosMessageType
    /// Client/service realm (e.g. `"CORP.EXAMPLE.COM"`), if present.
    public let realm: String?
    /// Client principal name (`cname`, components joined by `/`), if present.
    public let clientName: String?
    /// Service principal name (`sname`, components joined by `/`), if present.
    public let serviceName: String?
    /// Requested or chosen encryption types (`etype` numbers; e.g. 17 AES128, 18 AES256, 23 RC4-HMAC).
    public let encryptionTypes: [Int32]
    /// Error code (`error-code`) for `KRB-ERROR` messages (e.g. 6 = `KDC_ERR_C_PRINCIPAL_UNKNOWN`, 24 = `KDC_ERR_PREAUTH_FAILED`).
    public let errorCode: Int32?
    /// Optional human-readable `e-text` from `KRB-ERROR`.
    public let errorText: String?

    /// Parses a Kerberos v5 message from UDP payload or 4-byte TCP-framed bytes.
    public static func parse(_ data: Data) -> KerberosMessage? {
        guard !data.isEmpty else { return nil }
        let payload: Data
        let first = data[data.startIndex]
        // Check for APPLICATION constructed tag (0x60..0x7E) vs 4-byte TCP record mark.
        if (first & 0xE0) == 0x60 {
            payload = data
        } else if data.count >= 6 {
            let b = data.startIndex
            let tcpLen =
                Int(data[b]) << 24 | Int(data[b + 1]) << 16
                | Int(data[b + 2]) << 8 | Int(data[b + 3])
            guard tcpLen >= 4, tcpLen <= 1_048_576, 4 + tcpLen <= data.count else { return nil }
            payload = data[(b + 4)..<(b + 4 + tcpLen)]
        } else {
            return nil
        }

        guard let outer = try? ASN1Element.parse(payload),
            outer.elementClass == .application,
            let msgType = KerberosMessageType(rawValue: outer.tagNumber),
            let seq = try? outer.children().first,
            seq.isUniversal(ASN1Element.tagSequence),
            let fields = try? seq.children()
        else { return nil }

        var version: Int?
        var realm: String?
        var cname: String?
        var sname: String?
        var etypes: [Int32] = []
        var errorCode: Int32?
        var errorText: String?

        switch msgType {
        case .asReq, .tgsReq:
            // KDC-REQ ::= SEQUENCE { pvno[1], msg-type[2], padata[3] OPTIONAL, req-body[4] }
            for f in fields where f.elementClass == .contextSpecific {
                switch f.tagNumber {
                case 1:
                    if let v = try? f.children().first?.integerValue { version = Int(v) }
                case 4:
                    if let bodySeq = try? f.children().first,
                        let bodyFields = try? bodySeq.children()
                    {
                        for bf in bodyFields where bf.elementClass == .contextSpecific {
                            switch bf.tagNumber {
                            case 1: cname = parsePrincipalName(bf)
                            case 2: realm = try? bf.children().first?.stringValue
                            case 3: sname = parsePrincipalName(bf)
                            case 8:
                                // etype [8] SEQUENCE OF Int32
                                if let list = try? bf.children().first?.children() {
                                    etypes = list.compactMap { elem in
                                        elem.signedIntValue.flatMap { Int32(exactly: $0) }
                                    }
                                }
                            default: break
                            }
                        }
                    }
                default: break
                }
            }

        case .asRep, .tgsRep:
            // KDC-REP ::= SEQUENCE { pvno[0], msg-type[1], padata[2]?, crealm[3], cname[4], ticket[5], enc-part[6] }
            for f in fields where f.elementClass == .contextSpecific {
                switch f.tagNumber {
                case 0:
                    if let v = try? f.children().first?.integerValue { version = Int(v) }
                case 3:
                    realm = try? f.children().first?.stringValue
                case 4:
                    cname = parsePrincipalName(f)
                case 5:
                    // Ticket ::= [APPLICATION 1] SEQUENCE { tkt-vno[0], realm[1], sname[2], enc-part[3] }
                    if let tktApp = try? f.children().first,
                        let tktSeq = try? tktApp.children().first,
                        let tktFields = try? tktSeq.children()
                    {
                        for tf in tktFields where tf.elementClass == .contextSpecific {
                            if tf.tagNumber == 2 { sname = parsePrincipalName(tf) }
                            if tf.tagNumber == 3, let et = parseEncryptedDataEType(tf) {
                                etypes.append(et)
                            }
                        }
                    }
                case 6:
                    if let et = parseEncryptedDataEType(f), !etypes.contains(et) {
                        etypes.append(et)
                    }
                default: break
                }
            }

        case .krbError:
            // KRB-ERROR ::= SEQUENCE { pvno[0], msg-type[1], ..., error-code[6], crealm[7]?, cname[8]?, realm[9], sname[10], e-text[11]? }
            for f in fields where f.elementClass == .contextSpecific {
                switch f.tagNumber {
                case 0:
                    if let v = try? f.children().first?.integerValue { version = Int(v) }
                case 6:
                    if let code = try? f.children().first?.signedIntValue {
                        errorCode = Int32(exactly: code)
                    }
                case 7:
                    if realm == nil { realm = try? f.children().first?.stringValue }
                case 8:
                    cname = parsePrincipalName(f)
                case 9:
                    realm = try? f.children().first?.stringValue
                case 10:
                    sname = parsePrincipalName(f)
                case 11:
                    errorText = try? f.children().first?.stringValue
                default: break
                }
            }

        default:
            for f in fields where f.elementClass == .contextSpecific && f.tagNumber == 0 {
                if let v = try? f.children().first?.integerValue { version = Int(v) }
            }
        }

        guard let resolvedVersion = version, resolvedVersion == 5 else { return nil }
        return KerberosMessage(
            version: resolvedVersion,
            messageType: msgType,
            realm: realm,
            clientName: cname,
            serviceName: sname,
            encryptionTypes: etypes,
            errorCode: errorCode,
            errorText: errorText)
    }

    private static func parsePrincipalName(_ contextElement: ASN1Element) -> String? {
        // PrincipalName ::= SEQUENCE { name-type[0] Int32, name-string[1] SEQUENCE OF KerberosString }
        guard let seq = try? contextElement.children().first,
            let children = try? seq.children()
        else { return nil }
        for child in children where child.isContextSpecific(1) {
            if let strSeq = try? child.children().first,
                let parts = try? strSeq.children()
            {
                let strings = parts.compactMap(\.stringValue)
                if !strings.isEmpty { return strings.joined(separator: "/") }
            }
        }
        return nil
    }

    private static func parseEncryptedDataEType(_ contextElement: ASN1Element) -> Int32? {
        // EncryptedData ::= SEQUENCE { etype[0] Int32, kvno[1]?, cipher[2] }
        guard let seq = try? contextElement.children().first,
            let children = try? seq.children()
        else { return nil }
        for child in children where child.isContextSpecific(0) {
            if let v = try? child.children().first?.signedIntValue {
                return Int32(exactly: v)
            }
        }
        return nil
    }
}

// MARK: - LDAP v3 (RFC 4511 — SP-33)

/// Typed LDAP v3 protocol operations (RFC 4511 §4.1.1).
public enum LDAPOperation: Sendable, Equatable {
    /// `BindRequest` (APPLICATION 0): protocol version, bind DN, simple-auth flag.
    case bindRequest(version: Int, name: String, isSimpleAuth: Bool)
    /// `BindResponse` (APPLICATION 1): LDAP result code (0 = success), matched DN, diagnostic message.
    case bindResponse(resultCode: Int, matchedDN: String, diagnosticMessage: String)
    /// `UnbindRequest` (APPLICATION 2).
    case unbindRequest
    /// `SearchRequest` (APPLICATION 3): base DN, scope (0 base, 1 singleLevel, 2 wholeSubtree), requested attributes.
    case searchRequest(baseObject: String, scope: Int, attributes: [String])
    /// `SearchResultEntry` (APPLICATION 4): entry DN and attribute type names.
    case searchResultEntry(objectName: String, attributeNames: [String])
    /// `SearchResultDone` (APPLICATION 5): result code, matched DN, diagnostic message.
    case searchResultDone(resultCode: Int, matchedDN: String, diagnosticMessage: String)
    /// `ExtendedRequest` (APPLICATION 23): request OID (e.g. `1.3.6.1.4.1.1466.20037` for StartTLS).
    case extendedRequest(oid: String)
    /// `ExtendedResponse` (APPLICATION 24): result code and optional response OID.
    case extendedResponse(resultCode: Int, responseOID: String?)
    /// Other LDAP operation by raw APPLICATION tag number.
    case other(tag: UInt64)
}

/// A statelessly framed LDAP v3 message (RFC 4511) reusing `ASN1Element`.
public struct LDAPMessage: Sendable, Equatable {
    /// RFC 4511 §4.14 StartTLS Extended Request OID.
    public static let startTLSOID = "1.3.6.1.4.1.1466.20037"

    public let messageID: Int
    public let operation: LDAPOperation
    /// Total DER/BER message bytes consumed from the input buffer.
    public let bytesConsumed: Int

    /// True if this is an LDAP `StartTLS` Extended Request (`1.3.6.1.4.1.1466.20037`).
    public var isStartTLS: Bool {
        if case let .extendedRequest(oid) = operation {
            return oid == Self.startTLSOID
        }
        return false
    }

    /// Parses one LDAP message from the start of `data`, or `nil` if incomplete
    /// or not a valid LDAP message.
    public static func parse(_ data: Data) -> LDAPMessage? {
        guard let outer = try? ASN1Element.parse(data),
            outer.isUniversal(ASN1Element.tagSequence),
            let children = try? outer.children(),
            children.count >= 2,
            let msgIDRaw = children[0].integerValue,
            msgIDRaw <= UInt64(Int32.max)
        else { return nil }

        let opElem = children[1]
        guard opElem.elementClass == .application else { return nil }

        let op: LDAPOperation
        switch opElem.tagNumber {
        case 0:  // BindRequest ::= [APPLICATION 0] SEQUENCE { version INTEGER, name LDAPDN, authentication CHOICE }
            guard let fields = try? opElem.children(), fields.count >= 3,
                let ver = fields[0].integerValue
            else { return nil }
            let dn = String(decoding: fields[1].content, as: UTF8.self)
            // context [0] = simple password auth; [3] = SASL
            let isSimple = fields[2].isContextSpecific(0)
            op = .bindRequest(version: Int(ver), name: dn, isSimpleAuth: isSimple)

        case 1:  // BindResponse
            guard let fields = try? opElem.children(), fields.count >= 3,
                let code = fields[0].signedIntValue
            else { return nil }
            let matched = String(decoding: fields[1].content, as: UTF8.self)
            let diag = String(decoding: fields[2].content, as: UTF8.self)
            op = .bindResponse(resultCode: Int(code), matchedDN: matched, diagnosticMessage: diag)

        case 2:  // UnbindRequest
            op = .unbindRequest

        case 3:  // SearchRequest
            guard let fields = try? opElem.children(), fields.count >= 8,
                let scope = fields[1].signedIntValue
            else { return nil }
            let baseObj = String(decoding: fields[0].content, as: UTF8.self)
            var attrs: [String] = []
            if let attrElems = try? fields[7].children() {
                attrs = attrElems.map { String(decoding: $0.content, as: UTF8.self) }
            }
            op = .searchRequest(baseObject: baseObj, scope: Int(scope), attributes: attrs)

        case 4:  // SearchResultEntry
            guard let fields = try? opElem.children(), fields.count >= 2 else { return nil }
            let objName = String(decoding: fields[0].content, as: UTF8.self)
            var attrNames: [String] = []
            if let partialList = try? fields[1].children() {
                for partial in partialList {
                    if let first = try? partial.children().first {
                        attrNames.append(String(decoding: first.content, as: UTF8.self))
                    }
                }
            }
            op = .searchResultEntry(objectName: objName, attributeNames: attrNames)

        case 5:  // SearchResultDone
            guard let fields = try? opElem.children(), fields.count >= 3,
                let code = fields[0].signedIntValue
            else { return nil }
            let matched = String(decoding: fields[1].content, as: UTF8.self)
            let diag = String(decoding: fields[2].content, as: UTF8.self)
            op = .searchResultDone(resultCode: Int(code), matchedDN: matched, diagnosticMessage: diag)

        case 23:  // ExtendedRequest ::= [APPLICATION 23] SEQUENCE { requestName [0] LDAPOID, requestValue [1] OPTIONAL }
            guard let fields = try? opElem.children(),
                let nameElem = fields.first(where: { $0.isContextSpecific(0) })
            else { return nil }
            let oid = String(decoding: nameElem.content, as: UTF8.self)
            op = .extendedRequest(oid: oid)

        case 24:  // ExtendedResponse
            guard let fields = try? opElem.children(), fields.count >= 3,
                let code = fields[0].signedIntValue
            else { return nil }
            let respOID = fields.first(where: { $0.isContextSpecific(10) }).map {
                String(decoding: $0.content, as: UTF8.self)
            }
            op = .extendedResponse(resultCode: Int(code), responseOID: respOID)

        default:
            op = .other(tag: opElem.tagNumber)
        }

        return LDAPMessage(
            messageID: Int(msgIDRaw),
            operation: op,
            bytesConsumed: outer.raw.count)
    }
}
