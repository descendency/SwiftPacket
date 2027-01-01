import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Decrypts the records of one direction of a connection from SSL 3.0 to TLS 1.2, in order.
///
/// It knows the suites with AES (GCM, CCM and CBC), ChaCha20, Triple DES, DES and RC4, and those
/// that only authenticate. It checks the code of each record. Records are not independent in old
/// versions and with RC4, so each one must arrive, and only once.
///
/// ``TLSSessionDecryptor`` follows a whole connection and is easier to use.
public struct TLSRecordDecryptor: Sendable {
    private enum Cipher: Sendable {
        case aead(TLS12KeyBlock)
        case ccm(AESBlockCipher, iv: Data, tag: Int)
        case aes(AESBlockCipher, last: [UInt8])
        case des(DESBlockCipher, last: [UInt8])
        case stream(RC4Stream)
        case none
    }
    private var cipher: Cipher
    private let code: TLSRecordCode?
    private let version: UInt16
    private let isClient: Bool
    private let authenticatesCiphertext: Bool
    /// The number of the next record.
    public private(set) var sequenceNumber: UInt64 = 0

    /// Derives the keys that follow a ChangeCipherSpec.
    ///
    /// - Parameters:
    ///   - masterSecret: The 48 bytes of ``SSLKeyLogLabel/clientRandom``.
    ///   - version: The version that the server chose, 0x0300 to 0x0303.
    ///   - isClient: Whether the client sends these records.
    ///   - encryptThenMAC: Whether the server answered with that extension (RFC 7366). It changes
    ///     only suites with CBC.
    /// - Returns: `nil` if the suite is unknown, or a length is wrong.
    public init?(
        masterSecret: Data, clientRandom: Data, serverRandom: Data, cipherSuite: UInt16, version: UInt16,
        isClient: Bool, encryptThenMAC: Bool = false
    ) {
        guard masterSecret.count == 48, clientRandom.count == 32, serverRandom.count == 32,
            (0x0300...0x0303).contains(version)
        else { return nil }
        self.version = version
        self.isClient = isClient
        if version == 0x0303,
            let keys = TLS12KeyBlock.derive(
                masterSecret: masterSecret, clientRandom: clientRandom, serverRandom: serverRandom,
                cipherSuite: cipherSuite)
        {
            (cipher, code, authenticatesCiphertext) = (.aead(keys), nil, false)
            return
        }
        guard let suite = TLSOldSuite(cipherSuite), version == 0x0303 || suite.cipher.isOld else { return nil }
        let sizes = (code: suite.hash?.size ?? 0, key: suite.cipher.keyLength, iv: suite.cipher.ivLength)
        let material = TLSKeyDerivation.expand(
            masterSecret, serverRandom + clientRandom, version: version, usesSHA384: suite.hash == .sha384,
            count: 2 * (sizes.code + sizes.key + sizes.iv))
        // The client's part comes first in each pair.
        func part(_ start: Int, _ size: Int) -> Data {
            Data(material.dropFirst(2 * start + (isClient ? 0 : size)).prefix(size))
        }
        let key = part(sizes.code, sizes.key)
        let iv = part(sizes.code + sizes.key, sizes.iv)
        code = suite.hash.map { TLSRecordCode($0, key: part(0, sizes.code), isSSL3: version == 0x0300) }
        switch suite.cipher {
        case .aesCCM(_, let tag):
            guard let block = AESBlockCipher(key) else { return nil }
            cipher = .ccm(block, iv: iv, tag: tag)
        case .aesCBC:
            guard let block = AESBlockCipher(key) else { return nil }
            cipher = .aes(block, last: Array(iv))
        case .des, .tripleDES:
            guard let block = DESBlockCipher(key) else { return nil }
            cipher = .des(block, last: Array(iv))
        case .rc4:
            guard let stream = RC4Stream(key) else { return nil }
            cipher = .stream(stream)
        case .null: cipher = .none
        }
        authenticatesCiphertext = encryptThenMAC && suite.cipher.ivLength >= 8
    }

    /// The content of the next record, or `nil` if its code is wrong. Then later records cannot be
    /// read either.
    public mutating func decrypt(_ record: TLSRecord) -> Data? {
        guard record.isComplete else { return nil }
        return decrypt(contentType: record.contentType, version: record.legacyVersion, fragment: record.fragment)
    }

    /// The content of the next record, from what follows its header.
    public mutating func decrypt(contentType: UInt8, version: UInt16, fragment: Data) -> Data? {
        let plain: Data?
        switch cipher {
        case .aead(let keys):
            plain = keys.decryptRecord(
                contentType: contentType, version: version, fragment: fragment, sequenceNumber: sequenceNumber,
                isClient: isClient)
        case .ccm(let block, let iv, let tag):
            // The nonce starts with the secret part and ends with the part in the record (RFC 6655).
            guard fragment.count >= 8 + tag else { return nil }
            let size = fragment.count - 8 - tag
            let header = TLSRecordCode.header(sequenceNumber, contentType, version, size)
            plain = block.openCCM(
                fragment.dropFirst(8).dropLast(tag), tag: fragment.suffix(tag), nonce: iv + fragment.prefix(8),
                authenticating: header
            ).map { Data($0) }
        case .aes(let block, let last):
            plain = openCBC(fragment, last, type: contentType, version: version) { block.decryptCBC($0, initial: $1) }
            cipher = .aes(block, last: Array(fragment.suffix(16)))
        case .des(let block, let last):
            plain = openCBC(fragment, last, type: contentType, version: version) { block.decryptCBC($0, initial: $1) }
            cipher = .des(block, last: Array(fragment.suffix(8)))
        case .stream(var stream):
            plain = withoutCode(Data(stream.apply(fragment)), type: contentType, version: version)
            cipher = .stream(stream)
        case .none: plain = withoutCode(fragment, type: contentType, version: version)
        }
        if plain != nil { sequenceNumber += 1 }
        return plain
    }

    private func withoutCode(_ bytes: Data, type: UInt8, version: UInt16) -> Data? {
        guard let code else { return bytes }
        guard bytes.count >= code.size else { return nil }
        let text = bytes.dropLast(code.size)
        return code.matches(bytes.suffix(code.size), sequenceNumber, type, version, text) ? Data(text) : nil
    }

    private func openCBC(
        _ fragment: Data, _ last: [UInt8], type: UInt8, version: UInt16, _ decrypt: (Data, [UInt8]) -> [UInt8]?
    ) -> Data? {
        var sealed = fragment
        if authenticatesCiphertext {
            guard let rest = withoutCode(sealed, type: type, version: version) else { return nil }
            sealed = rest
        }
        // Since TLS 1.1, each record has its own initialization vector. Before, it is the last block
        // of the previous record.
        var initial = last
        if self.version >= 0x0302 {
            guard sealed.count >= last.count else { return nil }
            initial = Array(sealed.prefix(last.count))
            sealed = sealed.dropFirst(last.count)
        }
        guard !sealed.isEmpty, let bytes = decrypt(sealed, initial), let count = bytes.last.map(Int.init),
            count < bytes.count
        else { return nil }
        // SSL 3.0 leaves the other padding bytes open.
        if self.version == 0x0300 {
            guard count < last.count else { return nil }
        } else {
            guard bytes.suffix(count + 1).allSatisfy({ $0 == count }) else { return nil }
        }
        let content = Data(bytes.dropLast(count + 1))
        return authenticatesCiphertext ? content : withoutCode(content, type: type, version: version)
    }
}

/// The parts of a suite without AES-GCM and ChaCha20.
private struct TLSOldSuite {
    enum Cipher {
        case aesCBC(Int), aesCCM(Int, tag: Int), tripleDES, des, rc4, null

        var keyLength: Int {
            switch self {
            case .aesCBC(let size), .aesCCM(let size, _): size
            case .tripleDES: 24
            case .des: 8
            case .rc4: 16
            case .null: 0
            }
        }
        var ivLength: Int {
            switch self {
            case .aesCBC: 16
            case .aesCCM: 4
            case .tripleDES, .des: 8
            case .rc4, .null: 0
            }
        }
        /// Whether versions before TLS 1.2 have it.
        var isOld: Bool { if case .aesCCM = self { false } else { true } }
    }
    let cipher: Cipher
    /// The hash of the code, or `nil` if the cipher has its own.
    let hash: TLSRecordCode.Hash?

    init?(_ suite: UInt16) {
        switch suite {
        case 0x0001: (cipher, hash) = (.null, .md5)
        case 0x0002, 0x002C...0x002E, 0xC001, 0xC006, 0xC00B, 0xC010, 0xC015, 0xC039: (cipher, hash) = (.null, .sha1)
        case 0x003B, 0x00B0, 0x00B4, 0x00B8, 0xC03A: (cipher, hash) = (.null, .sha256)
        case 0x00B1, 0x00B5, 0x00B9, 0xC03B: (cipher, hash) = (.null, .sha384)
        case 0x0004, 0x0018: (cipher, hash) = (.rc4, .md5)
        case 0x0005, 0x008A, 0x008E, 0x0092, 0xC002, 0xC007, 0xC00C, 0xC011, 0xC016, 0xC033:
            (cipher, hash) = (.rc4, .sha1)
        case 0x0009, 0x000C, 0x000F, 0x0012, 0x0015, 0x001A: (cipher, hash) = (.des, .sha1)
        case 0x000A, 0x000D, 0x0010, 0x0013, 0x0016, 0x001B, 0x008B, 0x008F, 0x0093, 0xC003, 0xC008, 0xC00D, 0xC012,
            0xC017, 0xC01A...0xC01C, 0xC034:
            (cipher, hash) = (.tripleDES, .sha1)
        case 0x002F...0x0034, 0x008C, 0x0090, 0x0094, 0xC004, 0xC009, 0xC00E, 0xC013, 0xC018, 0xC01D...0xC01F, 0xC035:
            (cipher, hash) = (.aesCBC(16), .sha1)
        case 0x0035...0x003A, 0x008D, 0x0091, 0x0095, 0xC005, 0xC00A, 0xC00F, 0xC014, 0xC019, 0xC020...0xC022, 0xC036:
            (cipher, hash) = (.aesCBC(32), .sha1)
        case 0x003C, 0x003E...0x0040, 0x0067, 0x006C, 0x00AE, 0x00B2, 0x00B6, 0xC023, 0xC025, 0xC027, 0xC029, 0xC037:
            (cipher, hash) = (.aesCBC(16), .sha256)
        case 0x003D, 0x0068...0x006B, 0x006D: (cipher, hash) = (.aesCBC(32), .sha256)
        case 0x00AF, 0x00B3, 0x00B7, 0xC024, 0xC026, 0xC028, 0xC02A, 0xC038: (cipher, hash) = (.aesCBC(32), .sha384)
        case 0xC09C, 0xC09E, 0xC0A4, 0xC0A6, 0xC0AC, 0xD005: (cipher, hash) = (.aesCCM(16, tag: 16), nil)
        case 0xC09D, 0xC09F, 0xC0A5, 0xC0A7, 0xC0AD: (cipher, hash) = (.aesCCM(32, tag: 16), nil)
        case 0xC0A0, 0xC0A2, 0xC0A8, 0xC0AA, 0xC0AE, 0xD003: (cipher, hash) = (.aesCCM(16, tag: 8), nil)
        case 0xC0A1, 0xC0A3, 0xC0A9, 0xC0AB, 0xC0AF: (cipher, hash) = (.aesCCM(32, tag: 8), nil)
        default: return nil
        }
    }
}

/// The code that proves a record whose cipher does not.
struct TLSRecordCode: Sendable {
    enum Hash: Sendable {
        case md5, sha1, sha256, sha384

        var size: Int {
            switch self {
            case .md5: 16
            case .sha1: 20
            case .sha256: 32
            case .sha384: 48
            }
        }
    }
    private let hash: Hash
    private let key: Data
    private let isSSL3: Bool
    var size: Int { hash.size }

    init(_ hash: Hash, key: Data, isSSL3: Bool) { (self.hash, self.key, self.isSSL3) = (hash, key, isSSL3) }

    static func header(_ number: UInt64, _ type: UInt8, _ version: UInt16?, _ count: Int) -> [UInt8] {
        var header = withUnsafeBytes(of: number.bigEndian) { Array($0) }
        header.append(type)
        if let version { header += [UInt8(version >> 8), UInt8(version & 0xFF)] }
        return header + [UInt8(count >> 8 & 0xFF), UInt8(count & 0xFF)]
    }

    func matches(_ code: Data, _ number: UInt64, _ type: UInt8, _ version: UInt16, _ text: Data) -> Bool {
        // SSL 3.0 does not protect the version (RFC 6101 section 5.2.3.1).
        let header = Self.header(number, type, isSSL3 ? nil : version, text.count)
        switch hash {
        case .md5: return value(Insecure.MD5.self, header, text) == code
        case .sha1: return value(Insecure.SHA1.self, header, text) == code
        case .sha256: return value(SHA256.self, header, text) == code
        case .sha384: return value(SHA384.self, header, text) == code
        }
    }

    private func value<H: HashFunction>(_: H.Type, _ header: [UInt8], _ text: Data) -> Data {
        guard isSSL3 else {
            var code = HMAC<H>(key: SymmetricKey(data: key))
            code.update(data: header)
            code.update(data: text)
            return Data(code.finalize())
        }
        let count = hash == .md5 ? 48 : 40
        func round(_ pad: UInt8, _ parts: [Data]) -> Data {
            var state = H()
            state.update(data: key)
            state.update(data: [UInt8](repeating: pad, count: count))
            for part in parts { state.update(data: part) }
            return Data(state.finalize())
        }
        return round(0x5C, [round(0x36, [Data(header), text])])
    }
}

/// How each version makes keys from the master secret.
enum TLSKeyDerivation {
    static func expand(_ secret: Data, _ seed: Data, version: UInt16, usesSHA384: Bool, count: Int) -> Data {
        switch version {
        case 0x0303:
            return TLS12KeyBlock.prf(
                secret: secret, label: "key expansion", seed: seed, outputLength: count, useSHA384: usesSHA384)
        case 0x0300:
            // MD5(secret + SHA1("A" + secret + seed)), then with "BB" and so on (RFC 6101 section 6.2.2).
            var output = Data()
            var round: UInt8 = 0
            while output.count < count {
                let letters = Data(repeating: 0x41 + round, count: Int(round) + 1)
                let inner = Data(Insecure.SHA1.hash(data: letters + secret + seed))
                output += Data(Insecure.MD5.hash(data: secret + inner))
                round += 1
            }
            return output.prefix(count)
        default:
            // Two hashes with half of the secret each (RFC 2246 section 5).
            let seed = Data("key expansion".utf8) + seed
            let half = (secret.count + 1) / 2
            let first = chain(Insecure.MD5.self, secret.prefix(half), seed, count)
            let second = chain(Insecure.SHA1.self, secret.suffix(half), seed, count)
            return Data(zip(first, second).map { $0 ^ $1 })
        }
    }

    private static func chain<H: HashFunction>(_: H.Type, _ secret: Data, _ seed: Data, _ count: Int) -> Data {
        let key = SymmetricKey(data: secret)
        func code(_ bytes: Data) -> Data { Data(HMAC<H>.authenticationCode(for: bytes, using: key)) }
        var (output, link) = (Data(), code(seed))
        while output.count < count {
            output += code(link + seed)
            link = code(link)
        }
        return output.prefix(count)
    }
}
