import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// The field with which a domain signs a message (RFC 6376).
public struct DKIMSignature: Sendable, Hashable {
    /// All tags, without the blanks in their values.
    public let tags: [String: String]
    public let algorithm: String
    /// The domain that signs.
    public let domain: String
    /// The name of the key in the DNS.
    public let selector: String
    /// The signed header fields, in lower case.
    public let headerNames: [String]
    public let bodyHash: Data
    public let signature: Data
    public let headerCanonicalization: String
    public let bodyCanonicalization: String
    /// How much of the body is signed, if not all.
    public let bodyLength: Int?
    public var signedAt: Int? { tags["t"].flatMap(Int.init) }
    public var expiresAt: Int? { tags["x"].flatMap(Int.init) }

    /// Reads the value of a `DKIM-Signature` field.
    public init?(_ value: String) {
        var tags: [String: String] = [:]
        for item in value.split(separator: ";") {
            guard let equals = item.firstIndex(of: "=") else { continue }
            let name = item[..<equals].trimmingCharacters(in: .whitespacesAndNewlines)
            tags[name] = String(item[item.index(after: equals)...].filter { !$0.isWhitespace })
        }
        guard let algorithm = tags["a"], let domain = tags["d"], let selector = tags["s"], let names = tags["h"],
            let hash = tags["bh"], let signature = tags["b"]
        else { return nil }
        self.tags = tags
        self.algorithm = algorithm.lowercased()
        self.domain = domain
        self.selector = selector
        headerNames = names.lowercased().split(separator: ":").map(String.init)
        bodyHash = MIMEText.base64(Data(hash.utf8))
        self.signature = MIMEText.base64(Data(signature.utf8))
        let ways = (tags["c"] ?? "simple").lowercased().split(separator: "/").map(String.init)
        headerCanonicalization = ways.first ?? "simple"
        bodyCanonicalization = ways.count > 1 ? ways[1] : "simple"
        bodyLength = tags["l"].flatMap(Int.init)
    }

    /// Whether the body of the message is the one that was signed. Checking the signature itself
    /// needs the key from the DNS. Returns nil for an unknown algorithm.
    public func matchesBody(of message: MIMEEntity) -> Bool? {
        var body = Self.canonical(message.encodedBody, relaxed: bodyCanonicalization == "relaxed")
        if let bodyLength {
            guard bodyLength >= 0, bodyLength <= body.count else { return false }
            body = body.prefix(bodyLength)
        }
        if algorithm.hasSuffix("-sha256") { return Data(SHA256.hash(data: body)) == bodyHash }
        if algorithm.hasSuffix("-sha1") { return Data(Insecure.SHA1.hash(data: body)) == bodyHash }
        return nil
    }

    /// RFC 6376 §3.4.3 and §3.4.4.
    static func canonical(_ body: Data, relaxed: Bool) -> Data {
        var result = Data(capacity: body.count)
        if relaxed {
            var hasBlank = false
            for byte in body {
                if byte == 0x20 || byte == 0x09 { hasBlank = true; continue }
                if hasBlank, byte != 0x0D, byte != 0x0A { result.append(0x20) }
                hasBlank = false
                result.append(byte)
            }
        } else {
            result = Data(body)
        }
        let feed = Data([0x0D, 0x0A])
        while result.suffix(4) == feed + feed { result.removeLast(2) }
        if result == feed { result = Data() }
        if result.isEmpty { return relaxed ? result : feed }
        return result.suffix(2) == feed ? result : result + feed
    }
}

/// Bytes of OpenPGP as text (RFC 9580 §6).
public struct PGPArmor: Sendable, Hashable {
    /// Such as `PGP SIGNATURE`.
    public let label: String
    public let headers: [HTTPHeader]
    public let content: Data
    /// The optional check value after the bytes.
    public let checksum: UInt32?
    /// Whether the check value is right. Nil if there is none.
    public var isChecksumValid: Bool? { checksum.map { $0 == Self.crc24(content) } }

    public static func parse(_ data: Data) -> PGPArmor? {
        let lines = String(decoding: data, as: UTF8.self).split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard let start = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN PGP ") && $0.hasSuffix("-----") })
        else { return nil }
        let label = String(lines[start].dropFirst(11).dropLast(5))
        guard let end = lines[start...].firstIndex(of: "-----END \(label)-----") else { return nil }
        var headers = [HTTPHeader]()
        var (text, checksum): (String, UInt32?) = ("", nil)
        var isBody = false
        for line in lines[(start + 1)..<end] {
            if isBody {
                if line.hasPrefix("="), line.count == 5 {
                    let bytes = MIMEText.base64(Data(line.dropFirst().utf8))
                    if bytes.count == 3 { checksum = bytes.reduce(0) { $0 << 8 | UInt32($1) } }
                } else {
                    text += line
                }
            } else if line.isEmpty {
                isBody = true
            } else if let colon = line.firstIndex(of: ":") {
                headers.append(HTTPHeader(
                    name: String(line[..<colon]), value: line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
            }
        }
        return PGPArmor(label: label, headers: headers, content: MIMEText.base64(Data(text.utf8)), checksum: checksum)
    }

    static func crc24(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xB704CE
        for byte in data {
            crc ^= UInt32(byte) << 16
            for _ in 0..<8 {
                crc <<= 1
                if crc & 0x100_0000 != 0 { crc ^= 0x186_4CFB }
            }
        }
        return crc & 0xFF_FFFF
    }
}
