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

/// A Kerberos message in a UDP datagram. A TCP stream has a length before each
/// message; use ``KerberosMessage/parse(_:)`` there.
public struct Kerberos: Layer {
    public static let layerType = LayerType.kerberos

    public let message: KerberosMessage

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct KerberosDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        guard let first = data.first else { throw DecodingError.insufficientBytes(needed: 1, available: 0) }
        guard first & 0xE0 == 0x60, let message = KerberosMessage.parse(data) else {
            throw DecodingError.malformed("not a Kerberos message")
        }
        return DecodeResult(layer: Kerberos(message: message, bytes: data), next: .done)
    }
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
    /// The message without the length that TCP has before it.
    let bytes: Data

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
                    if let v = try? f.children().first?.integerValue { version = Int(exactly: v) }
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
                    if let v = try? f.children().first?.integerValue { version = Int(exactly: v) }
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
                    if let v = try? f.children().first?.integerValue { version = Int(exactly: v) }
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
                if let v = try? f.children().first?.integerValue { version = Int(exactly: v) }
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
            errorText: errorText,
            bytes: outer.raw)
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

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields.
extension Kerberos: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
