import Foundation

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
    /// What the client or server adds to the operation, such as paging.
    public let controls: [LDAPControl]
    /// The operation as encoded. ``body`` reads all of it.
    let element: Data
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
                let ver = fields[0].integerValue.flatMap({ Int(exactly: $0) })
            else { return nil }
            let dn = String(decoding: fields[1].content, as: UTF8.self)
            // context [0] = simple password auth; [3] = SASL
            let isSimple = fields[2].isContextSpecific(0)
            op = .bindRequest(version: ver, name: dn, isSimpleAuth: isSimple)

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
            controls: children.dropFirst(2).first { $0.isContextSpecific(0) }.map(LDAPControl.list) ?? [],
            element: opElem.raw,
            bytesConsumed: outer.raw.count)
    }
}
