import Foundation

/// The certificate that an OCSP message is about (RFC 6960 §4.1.1): its number, and hashes of who issued it.
public struct OCSPCertificateID: Sendable, Hashable, Codable {
    /// The hash as a dotted-decimal OID.
    public let hashAlgorithmOID: String
    /// Of the encoded name of the issuer.
    public let issuerNameHash: Data
    /// Of the public key of the issuer.
    public let issuerKeyHash: Data
    /// As its raw big-endian bytes, as in ``X509Certificate/serialNumber``.
    public let serialNumber: Data

    /// Lowercase hex, as in ``X509Certificate/serialNumberHex``.
    public var serialNumberHex: String { LowercaseHex.string(serialNumber) }
    /// The usual name, such as `sha1`, or the OID.
    public var hashAlgorithm: String {
        switch hashAlgorithmOID {
        case "1.2.840.113549.2.5": "md5"
        case "1.3.14.3.2.26": "sha1"
        case "2.16.840.1.101.3.4.2.1": "sha256"
        case "2.16.840.1.101.3.4.2.2": "sha384"
        case "2.16.840.1.101.3.4.2.3": "sha512"
        case "2.16.840.1.101.3.4.2.4": "sha224"
        default: hashAlgorithmOID
        }
    }
}

/// A question whether certificates are still valid (RFC 6960 §4.1), from the body of an HTTP `POST` or the
/// path of a `GET`.
public struct OCSPRequest: Sendable, Hashable, Codable {
    public let certificates: [OCSPCertificateID]
    /// A random value that the answer repeats.
    public let nonce: Data?
    public let isSigned: Bool
    /// Who asks, if the request has a directory name for that.
    public let requestor: String?

    /// Parses a request, which must fill `der`.
    public init?(der: Data) {
        guard let message = try? ASN1Element.parse(der), message.raw.count == der.count,
            message.isUniversal(ASN1Element.tagSequence), let parts = try? message.children(),
            let content = parts.first, content.isUniversal(ASN1Element.tagSequence), var fields = try? content.children()[...],
            parts.count == 1 || parts.count == 2 && parts[1].isContextSpecific(0)
        else { return nil }
        // version [0] and requestorName [1]
        var requestor: String?
        while let field = fields.first, field.isContextSpecific(0) || field.isContextSpecific(1) {
            // requestorName is a GeneralName, in which [4] is a directory name.
            if field.isContextSpecific(1), let name = try? field.children().first, name.isContextSpecific(4) {
                requestor = (try? name.children().first).flatMap(OCSPResponse.name)
            }
            fields.removeFirst()
        }
        self.requestor = requestor
        guard let list = fields.popFirst(), list.isUniversal(ASN1Element.tagSequence), let requests = try? list.children()
        else { return nil }
        var certificates: [OCSPCertificateID] = []
        for request in requests {
            guard request.isUniversal(ASN1Element.tagSequence), let id = try? request.children().first.flatMap(OCSPCertificateID.init)
            else { return nil }
            certificates.append(id)
        }
        self.certificates = certificates
        nonce = fields.first { $0.isContextSpecific(2) }.flatMap(OCSPResponse.nonce)
        isSigned = parts.count == 2
    }

    /// Parses the request in the path of a `GET` (RFC 6960 §A.1), which ends with the request in base64. Some
    /// clients escape its slashes, and some do not.
    public init?(path: some StringProtocol) {
        // Base64 of a SEQUENCE starts with M.
        var starts = 0
        var rest = Substring(path)
        while let slash = rest.firstIndex(of: "/") {
            rest = rest[rest.index(after: slash)...]
            guard rest.first == "M" else { continue }
            if let der = Self.decode(rest), let request = OCSPRequest(der: der) {
                self = request
                return
            }
            starts += 1
            guard starts < 8 else { return nil }
        }
        return nil
    }

    private static func decode(_ text: Substring) -> Data? {
        guard text.utf8.count >= 60, text.utf8.count <= 65_536, var plain = text.removingPercentEncoding else { return nil }
        while plain.last == "=" { plain.removeLast() }
        return Data(base64Encoded: plain + String(repeating: "=", count: (4 - plain.utf8.count % 4) % 4))
    }
}

/// An answer about certificates (RFC 6960 §4.2), from HTTP or stapled to a TLS handshake. Nothing checks its
/// signature.
public struct OCSPResponse: Sendable, Hashable, Codable {
    public enum Responder: Sendable, Hashable, Codable {
        /// As ``X509DistinguishedName/description``.
        case name(String)
        /// The SHA-1 of the responder's public key.
        case keyHash(Data)
    }

    public enum Status: Sendable, Hashable, Codable {
        case good
        /// The reason is a number of RFC 5280 §5.3.1; ``OCSPResponse/reasonName(_:)`` has its name.
        case revoked(at: Date, reason: UInt8?)
        /// The responder does not know the certificate.
        case unknown
    }

    public struct Answer: Sendable, Hashable, Codable {
        public let certificate: OCSPCertificateID
        public let status: Status
        /// When the status was known to be correct.
        public let thisUpdate: Date
        /// When there will be a newer one.
        public let nextUpdate: Date?
    }

    /// The `OCSPResponseStatus`: zero for success; ``statusName`` has its name.
    public let status: UInt8
    /// The rest is empty after a failure, and for a kind of answer other than the basic one.
    public let answers: [Answer]
    public let responder: Responder?
    public let producedAt: Date?
    public let nonce: Data?
    /// The signature algorithm as a dotted-decimal OID.
    public let signatureAlgorithmOID: String?
    /// The encoded certificates with which to check the signature.
    public let certificates: [Data]

    /// Parses an answer, which must fill `der`.
    public init?(der: Data) {
        guard let message = try? ASN1Element.parse(der), message.raw.count == der.count,
            message.isUniversal(ASN1Element.tagSequence), let parts = try? message.children(), let first = parts.first,
            first.isUniversal(ASN1Element.tagEnumerated), first.content.count == 1, let status = first.content.first
        else { return nil }
        self.status = status
        if parts.count == 1 {
            guard status != 0 else { return nil }
            (answers, responder, producedAt, nonce, signatureAlgorithmOID, certificates) = ([], nil, nil, nil, nil, [])
            return
        }
        // responseBytes [0] EXPLICIT SEQUENCE { responseType, response OCTET STRING }
        guard parts.count == 2, parts[1].isContextSpecific(0), let inner = try? parts[1].children().first?.children(),
            inner.count == 2, let type = inner[0].oidValue, inner[1].isUniversal(ASN1Element.tagOctetString)
        else { return nil }
        guard type == "1.3.6.1.5.5.7.48.1.1" else {
            (answers, responder, producedAt, nonce, signatureAlgorithmOID, certificates) = ([], nil, nil, nil, nil, [])
            return
        }
        // BasicOCSPResponse ::= SEQUENCE { tbsResponseData, signatureAlgorithm, signature, certs [0] }
        guard let basic = try? ASN1Element.parse(inner[1].content).children(), basic.count >= 3,
            var fields = try? basic[0].children()[...], basic[0].isUniversal(ASN1Element.tagSequence)
        else { return nil }
        if let version = fields.first, version.isContextSpecific(0) { fields.removeFirst() }
        guard let responder = fields.popFirst(), let time = fields.popFirst(), time.isUniversal(ASN1Element.tagGeneralizedTime),
            let list = fields.popFirst(), list.isUniversal(ASN1Element.tagSequence), let items = try? list.children()
        else { return nil }
        var answers: [Answer] = []
        for item in items {
            guard let answer = Answer(item) else { return nil }
            answers.append(answer)
        }
        self.answers = answers
        self.responder = Responder(responder)
        producedAt = time.timeValue
        nonce = fields.first { $0.isContextSpecific(1) }.flatMap(Self.nonce)
        signatureAlgorithmOID = try? basic[1].children().first?.oidValue
        certificates =
            (basic.dropFirst(3).first { $0.isContextSpecific(0) }.flatMap { try? $0.children().first?.children() } ?? []).map(\.raw)
    }

    /// The name of the status in the specification.
    public var statusName: String {
        switch status {
        case 0: "successful"
        case 1: "malformedRequest"
        case 2: "internalError"
        case 3: "tryLater"
        case 5: "sigRequired"
        case 6: "unauthorized"
        default: "unknown-\(status)"
        }
    }

    /// The name of a reason in the specification.
    public static func reasonName(_ reason: UInt8) -> String {
        switch reason {
        case 0: "unspecified"
        case 1: "keyCompromise"
        case 2: "cACompromise"
        case 3: "affiliationChanged"
        case 4: "superseded"
        case 5: "cessationOfOperation"
        case 6: "certificateHold"
        case 8: "removeFromCRL"
        case 9: "privilegeWithdrawn"
        case 10: "aACompromise"
        default: "unknown-\(reason)"
        }
    }

    fileprivate static func name(_ element: ASN1Element) -> String? {
        (try? element.raw.withUnsafeBytes { try X509Certificate.parseName(BorrowedASN1Element(parsing: $0)) })?.description
    }

    /// The nonce in `[n] EXPLICIT Extensions` (RFC 8954).
    fileprivate static func nonce(in element: ASN1Element) -> Data? {
        for item in (try? element.children().first?.children()) ?? [] {
            guard let parts = try? item.children(), parts.first?.oidValue == "1.3.6.1.5.5.7.48.1.2", let value = parts.last,
                value.isUniversal(ASN1Element.tagOctetString)
            else { continue }
            // Old clients leave out the inner string.
            if let inner = try? ASN1Element.parse(value.content), inner.isUniversal(ASN1Element.tagOctetString),
                inner.raw.count == value.content.count
            {
                return inner.content
            }
            return value.content
        }
        return nil
    }
}

extension OCSPCertificateID {
    fileprivate init?(_ element: ASN1Element) {
        guard element.isUniversal(ASN1Element.tagSequence), let parts = try? element.children(), parts.count == 4,
            let algorithm = try? parts[0].children().first?.oidValue, parts[1].isUniversal(ASN1Element.tagOctetString),
            parts[2].isUniversal(ASN1Element.tagOctetString), parts[3].isUniversal(ASN1Element.tagInteger)
        else { return nil }
        hashAlgorithmOID = algorithm
        issuerNameHash = parts[1].content
        issuerKeyHash = parts[2].content
        let number = parts[3].content.drop { $0 == 0 }
        serialNumber = number.isEmpty ? Data([0]) : Data(number)
    }
}

extension OCSPResponse.Responder {
    fileprivate init?(_ element: ASN1Element) {
        guard let value = try? element.children().first else { return nil }
        if element.isContextSpecific(2), value.isUniversal(ASN1Element.tagOctetString) {
            self = .keyHash(value.content)
        } else if element.isContextSpecific(1),
            let name = OCSPResponse.name(value)
        {
            self = .name(name)
        } else {
            return nil
        }
    }
}

extension OCSPResponse.Answer {
    fileprivate init?(_ element: ASN1Element) {
        guard element.isUniversal(ASN1Element.tagSequence), let parts = try? element.children(), parts.count >= 3,
            let id = OCSPCertificateID(parts[0]), let status = OCSPResponse.Status(parts[1]),
            parts[2].isUniversal(ASN1Element.tagGeneralizedTime), let time = parts[2].timeValue
        else { return nil }
        certificate = id
        self.status = status
        thisUpdate = time
        nextUpdate = parts.dropFirst(3).first { $0.isContextSpecific(0) }.flatMap { try? $0.children().first?.timeValue }
    }
}

extension OCSPResponse.Status {
    fileprivate init?(_ element: ASN1Element) {
        if element.isContextSpecific(0) {
            self = .good
        } else if element.isContextSpecific(1) {
            // RevokedInfo, with an implicit tag.
            guard let parts = try? element.children(), let time = parts.first?.timeValue else { return nil }
            let reason = parts.dropFirst().first { $0.isContextSpecific(0) }.flatMap { try? $0.children().first }
            self = .revoked(
                at: time, reason: reason.flatMap { $0.isUniversal(ASN1Element.tagEnumerated) && $0.content.count == 1 ? $0.content.first : nil })
        } else if element.isContextSpecific(2) {
            self = .unknown
        } else {
            return nil
        }
    }
}
