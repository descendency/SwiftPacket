import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// A key of Kerberos, such as the long-term key of a service or the key of one session.
public struct KerberosKey: Sendable, Hashable {
    /// The cipher, by its registered number.
    public let encryptionType: Int32
    public let bytes: Data

    /// Returns `nil` for an unknown cipher or a key of the wrong size. Known are AES with SHA-1 (17 and 18)
    /// or SHA-2 (19 and 20), and RC4 (23).
    public init?(encryptionType: Int32, bytes: Data) {
        guard let size = Self.sizes[encryptionType], bytes.count == size else { return nil }
        self.encryptionType = encryptionType
        self.bytes = Data(bytes)
    }
    private static let sizes: [Int32: Int] = [17: 16, 18: 32, 19: 16, 20: 32, 23: 16]

    private static let names: [Int32: String] = [
        1: "des-cbc-crc", 3: "des-cbc-md5", 16: "des3-cbc-sha1-kd", 17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96",
        19: "aes128-cts-hmac-sha256-128", 20: "aes256-cts-hmac-sha384-192", 23: "rc4-hmac", 24: "rc4-hmac-exp",
        25: "camellia128-cts-cmac", 26: "camellia256-cts-cmac",
    ]
    /// The registered name of a cipher.
    public static func name(of encryptionType: Int32) -> String? { names[encryptionType] }

    /// Opens encrypted data and checks that it is intact. Each purpose of a key has a number (RFC 4120
    /// §7.5.1).
    public func decrypt(_ data: Data, usage: UInt32) -> Data? { KerberosOpener(self, usage: usage)?.open(data) }

    init?(_ element: ASN1Element?) {
        guard let element, let fields = try? KerberosFields(element), let type = try? fields.number(0),
            let value = try? fields.need(1).content
        else { return nil }
        self.init(encryptionType: type, bytes: value)
    }
}

/// A key for one purpose. Deriving it costs more than opening a short message with it.
struct KerberosOpener: Sendable {
    private enum Cipher {
        case aes(AESBlockCipher, check: Data, type: Int32)
        case rc4(Data)
    }
    private let cipher: Cipher

    init?(_ key: KerberosKey, usage: UInt32) {
        let number = (0..<4).map { UInt8(truncatingIfNeeded: usage >> (24 - 8 * $0)) }
        switch key.encryptionType {
        case 17, 18:
            guard let base = AESBlockCipher(key.bytes) else { return nil }
            func derive(_ purpose: UInt8) -> Data {
                // RFC 3961 §5.1, with the encryption of a block as the random function.
                var block = Self.fold(number + [purpose], to: 16)
                var bytes: [UInt8] = []
                while bytes.count < key.bytes.count {
                    base.encrypt(&block)
                    bytes += block
                }
                return Data(bytes.prefix(key.bytes.count))
            }
            guard let cipher = AESBlockCipher(derive(0xAA)) else { return nil }
            self.cipher = .aes(cipher, check: derive(0x55), type: key.encryptionType)
        case 19, 20:
            let isLong = key.encryptionType == 20
            func derive(_ purpose: UInt8, bits: Int) -> Data {
                let input = Data([0, 0, 0, 1] + number + [purpose, 0, 0, 0, UInt8(bits >> 8), UInt8(bits & 0xFF)])
                return Self.code(input, key.bytes, isLong ? 384 : 256).prefix(bits / 8)
            }
            guard let cipher = AESBlockCipher(derive(0xAA, bits: isLong ? 256 : 128)) else { return nil }
            self.cipher = .aes(cipher, check: derive(0x55, bits: isLong ? 192 : 128), type: key.encryptionType)
        case 23:
            // RFC 4757 §3 has other numbers for a few purposes, the lowest byte first.
            let mapped: UInt32 = usage == 3 || usage == 9 ? 8 : usage == 23 ? 13 : usage
            let number = (0..<4).map { UInt8(truncatingIfNeeded: mapped >> (8 * $0)) }
            cipher = .rc4(Self.code(Data(number), key.bytes, 5))
        default: return nil
        }
    }

    func open(_ data: Data) -> Data? {
        switch cipher {
        case .aes(let cipher, let check, let type):
            let size = type == 19 ? 16 : type == 20 ? 24 : 12
            guard data.count >= 16 + size else { return nil }
            let sealed = data.dropLast(size)
            let zero = [UInt8](repeating: 0, count: 16)
            guard let plain = Self.openStolen(sealed, cipher) else { return nil }
            let code: Data
            switch type {
            case 19: code = Self.code(zero + sealed, check, 256)
            case 20: code = Self.code(zero + sealed, check, 384)
            default: code = Self.code(Data(plain), check, 1)
            }
            guard code.prefix(size) == data.suffix(size) else { return nil }
            // A random block comes first.
            return Data(plain.dropFirst(16))
        case .rc4(let key):
            guard data.count >= 24 else { return nil }
            let code = data.prefix(16)
            guard var stream = RC4Stream(Self.code(code, key, 5)) else { return nil }
            let plain = Data(stream.apply(data.dropFirst(16)))
            guard Self.code(plain, key, 5) == code else { return nil }
            return Data(plain.dropFirst(8))
        }
    }

    /// CBC where the last two blocks change places and the last one is cut (RFC 3962 §5).
    private static func openStolen(_ data: Data, _ cipher: AESBlockCipher) -> [UInt8]? {
        var bytes = [UInt8](data)
        let zero = [UInt8](repeating: 0, count: 16)
        guard bytes.count > 16 else { return cipher.decryptCBC(bytes, initial: zero) }
        let count = bytes.count
        let start = (count - 1) / 16 * 16
        let last = Array(bytes[(start - 16)..<start])
        guard let middle = cipher.decryptCBC(last, initial: zero) else { return nil }
        var end = [UInt8](bytes[start...])
        end += middle[end.count...]
        end += last
        bytes.replaceSubrange((start - 16)..., with: end)
        return cipher.decryptCBC(bytes, initial: zero).map { Array($0.prefix(count)) }
    }

    /// Spreads bytes over another length (RFC 3961 §5.1).
    static func fold(_ bytes: [UInt8], to count: Int) -> [UInt8] {
        func divisor(_ a: Int, _ b: Int) -> Int { b == 0 ? a : divisor(b, a % b) }
        let length = bytes.count / divisor(bytes.count, count) * count
        let bits = bytes.count * 8
        var sum = [Int](repeating: 0, count: count)
        for place in 0..<length {
            // Every copy turns right by 13 bits more than the one before.
            let start = (place % bytes.count * 8 - 13 * (place / bytes.count)) % bits
            let first = (start + bits) % bits
            let pair = Int(bytes[first / 8]) << 8 | Int(bytes[(first / 8 + 1) % bytes.count])
            sum[place % count] += pair >> (8 - first % 8) & 0xFF
        }
        // Add with the carry going round.
        var carry = 0
        repeat {
            for place in stride(from: count - 1, through: 0, by: -1) {
                let value = sum[place] + carry
                sum[place] = value & 0xFF
                carry = value >> 8
            }
        } while carry > 0
        return sum.map { UInt8($0) }
    }

    /// An HMAC with MD5 (5), SHA-1 (1), SHA-256 or SHA-384.
    static func code(_ data: Data, _ key: Data, _ hash: Int) -> Data {
        let key = SymmetricKey(data: key)
        switch hash {
        case 5: return Data(HMAC<Insecure.MD5>.authenticationCode(for: data, using: key))
        case 1: return Data(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key))
        case 256: return Data(HMAC<SHA256>.authenticationCode(for: data, using: key))
        default: return Data(HMAC<SHA384>.authenticationCode(for: data, using: key))
        }
    }
}

/// The long-term keys of services, as their computers store them in a file.
public struct KerberosKeytab: Sendable {
    public struct Entry: Sendable, Equatable {
        /// Such as `ldap/dc1.example.test@EXAMPLE.TEST`.
        public let principal: String
        public let keyVersion: UInt32
        /// `nil` if the cipher is unknown.
        public let key: KerberosKey?
    }
    public let entries: [Entry]
    public var keys: [KerberosKey] { entries.compactMap(\.key) }

    /// Reads a file of format version 2, the only one in use.
    public init?(_ data: Data) {
        var reader = ByteReader(data)
        guard (try? reader.readUInt16()) == 0x0502 else { return nil }
        var entries: [Entry] = []
        while let size = try? reader.readUInt32() {
            let count = Int(Int32(bitPattern: size))
            // A deleted entry leaves a hole.
            guard let bytes = try? reader.readBytes(abs(count)) else { break }
            if count > 0, let entry = Self.entry(bytes) { entries.append(entry) }
        }
        self.entries = entries
    }

    private static func entry(_ bytes: Data) -> Entry? {
        var reader = ByteReader(bytes)
        func text() throws -> String { String(decoding: try reader.readBytes(Int(try reader.readUInt16())), as: UTF8.self) }
        do {
            let count = try reader.readUInt16()
            let realm = try text()
            let parts = try (0..<count).map { _ in try text() }
            // The type of the name and the time.
            try reader.skip(8)
            var version = UInt32(try reader.readUInt8())
            let type = try reader.readUInt16()
            let key = try reader.readBytes(Int(try reader.readUInt16()))
            // Versions above 255 need a longer field at the end.
            if let long = try? reader.readUInt32(), long != 0 { version = long }
            return Entry(
                principal: parts.joined(separator: "/") + "@" + realm, keyVersion: version,
                key: KerberosKey(encryptionType: Int32(type), bytes: key))
        } catch { return nil }
    }
}

/// What a client and a service agreed on with a ticket, for reading what they seal afterwards (RFC 4121).
///
/// Make it from the request that carries the ticket and the long-term key of the service, and give it the
/// answer of the service if there is one.
public struct KerberosSecurityContext: Sendable {
    /// Such as `alice@EXAMPLE.TEST`.
    public let client: String
    public let sessionKey: KerberosKey
    /// The key that the client chose for this connection.
    public let clientKey: KerberosKey?
    /// The key that the service chose for this connection.
    public private(set) var serverKey: KerberosKey?
    private var openers: [Int: KerberosOpener] = [:]

    public init?(request: KerberosApplicationRequest, serviceKeys: [KerberosKey]) {
        let sealed = request.ticket.encrypted
        for key in serviceKeys where key.encryptionType == sealed.encryptionType {
            guard let plain = key.decrypt(sealed.data, usage: 2), let ticket = Self.fields(plain, 3),
                let session = KerberosKey(ticket[1]), let name = try? KerberosName(ticket.need(3)),
                let realm = try? ticket.text(2),
                let proof = session.decrypt(request.authenticator.data, usage: 11),
                let authenticator = Self.fields(proof, 2)
            else { continue }
            client = "\(name)@\(realm)"
            sessionKey = session
            clientKey = KerberosKey(authenticator[6])
            return
        }
        return nil
    }

    private static func fields(_ bytes: Data, _ tag: UInt64) -> KerberosFields? {
        guard let element = try? ASN1Element.parse(bytes), element.isApplication(tag),
            let list = try? element.children().first
        else { return nil }
        return try? KerberosFields(list)
    }

    /// Reads the answer of the service, which may choose another key. Returns whether it belongs here.
    @discardableResult
    public mutating func receive(_ reply: KerberosEncryptedData) -> Bool {
        guard let plain = sessionKey.decrypt(reply.data, usage: 12), let fields = Self.fields(plain, 27) else { return false }
        if let key = KerberosKey(fields[2]) {
            serverKey = key
            openers = [:]
        }
        return true
    }

    /// The cipher of messages from one side.
    public var encryptionType: Int32 { (serverKey ?? clientKey ?? sessionKey).encryptionType }

    /// Opens a sealed message, or takes the signature from a signed one.
    public mutating func unwrap(_ token: GSSWrapToken) -> Data? {
        guard token.isSealed else { return token.signedMessage }
        guard let key = token.usesServerKey ? serverKey : clientKey ?? sessionKey else { return nil }
        let place = (token.isFromAcceptor ? 1 : 0) | (token.usesServerKey ? 2 : 0)
        if openers[place] == nil { openers[place] = KerberosOpener(key, usage: token.isFromAcceptor ? 22 : 24) }
        guard let plain = openers[place]?.open(token.unrotated), plain.count >= 16 + Int(token.extraCount) else { return nil }
        // A copy of the header ends the message, so that nobody can change it.
        let header = GSSWrapToken(Data(plain.suffix(16)))
        guard header?.sequenceNumber == token.sequenceNumber, header?.isFromAcceptor == token.isFromAcceptor else { return nil }
        return plain.dropLast(16 + Int(token.extraCount))
    }

    /// Opens a token of either format: that of RFC 4121, or that of RC4 (RFC 4757 §7.3).
    public mutating func unwrap(_ token: Data) -> Data? {
        if let token = GSSWrapToken(token) { return unwrap(token) }
        for key in [serverKey, clientKey, sessionKey] {
            guard let key, key.encryptionType == 23 else { continue }
            if let plain = Self.unwrapRC4(token, key.bytes) { return plain }
        }
        return nil
    }

    private static func unwrapRC4(_ token: Data, _ key: Data) -> Data? {
        guard let outer = try? ASN1Element.parse(token), outer.isApplication(0),
            let name = try? ASN1Element.parse(outer.content), name.oidValue == "1.2.840.113554.1.2.2"
        else { return nil }
        // The length of this format leaves out the message in some versions of Windows.
        let bytes = Data(token.dropFirst(token.distance(from: token.startIndex, to: name.raw.endIndex)))
        // Signed with HMAC-MD5 (17), and sealed with RC4 (16) or not at all.
        let isSealed = bytes.dropFirst(4).starts(with: [0x10, 0])
        guard bytes.count > 32, bytes.starts(with: [2, 1, 0x11, 0]), isSealed || bytes.dropFirst(4).starts(with: [0xFF, 0xFF])
        else { return nil }
        let zero = Data(count: 4)
        let checksum = Data(bytes.dropFirst(16).prefix(8))
        var content = Data(bytes.dropFirst(24))
        if isSealed {
            let sequenceKey = KerberosOpener.code(checksum, KerberosOpener.code(zero, key, 5), 5)
            guard var sequence = RC4Stream(sequenceKey) else { return nil }
            let place = Data(sequence.apply(bytes.dropFirst(8).prefix(8)))
            let number = place.prefix(4)
            // The side that wrote it follows: zeros for the client, ones for the service.
            guard Set(place.suffix(4)).count == 1, place.last == 0 || place.last == 0xFF else { return nil }
            let local = Data(key.map { $0 ^ 0xF0 })
            let sealingKey = KerberosOpener.code(Data(number), KerberosOpener.code(zero, local, 5), 5)
            guard var stream = RC4Stream(sealingKey) else { return nil }
            content = Data(stream.apply(content))
        }
        let signingKey = KerberosOpener.code(Data("signaturekey\0".utf8), key, 5)
        let digest = Data(Insecure.MD5.hash(data: Data([13, 0, 0, 0]) + bytes.prefix(8) + content))
        guard KerberosOpener.code(digest, signingKey, 5).prefix(8) == checksum, let padding = content.last,
            (1...8).contains(padding), content.count >= 8 + Int(padding)
        else { return nil }
        return Data(content.dropFirst(8).dropLast(Int(padding)))
    }
}
