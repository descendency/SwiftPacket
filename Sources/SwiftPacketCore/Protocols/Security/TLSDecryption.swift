import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

// MARK: - SSLKEYLOGFILE parser (RFC / NSS key log format, pcapng DSB "TLSK")

/// Standard NSS `SSLKEYLOGFILE` secret label.
public enum SSLKeyLogLabel: String, Sendable, Hashable {
    /// TLS 1.2 (and earlier) 48-byte master secret (`CLIENT_RANDOM`).
    case clientRandom = "CLIENT_RANDOM"
    /// TLS 1.3 0-RTT early traffic secret.
    case clientEarlyTrafficSecret = "CLIENT_EARLY_TRAFFIC_SECRET"
    /// TLS 1.3 client handshake traffic secret.
    case clientHandshakeTrafficSecret = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
    /// TLS 1.3 server handshake traffic secret.
    case serverHandshakeTrafficSecret = "SERVER_HANDSHAKE_TRAFFIC_SECRET"
    /// TLS 1.3 client application traffic secret (generation 0).
    case clientTrafficSecret0 = "CLIENT_TRAFFIC_SECRET_0"
    /// TLS 1.3 server application traffic secret (generation 0).
    case serverTrafficSecret0 = "SERVER_TRAFFIC_SECRET_0"
    /// TLS 1.3 exporter master secret.
    case exporterSecret = "EXPORTER_SECRET"
    /// TLS 1.3 early exporter master secret.
    case earlyExporterSecret = "EARLY_EXPORTER_SECRET"
}

/// One parsed entry from an NSS `SSLKEYLOGFILE` (or pcapng Decryption Secrets Block).
public struct SSLKeyLogEntry: Sendable, Hashable {
    public let label: SSLKeyLogLabel
    /// 32-byte `ClientHello.random`.
    public let clientRandom: Data
    /// Secret bytes (48 bytes for TLS 1.2 `CLIENT_RANDOM`; 32 or 48 bytes for TLS 1.3).
    public let secret: Data

    public init(label: SSLKeyLogLabel, clientRandom: Data, secret: Data) {
        self.label = label
        self.clientRandom = clientRandom
        self.secret = secret
    }
}

/// Parsed collection of NSS `SSLKEYLOGFILE` secrets, indexed by
/// `(clientRandom, label)` for O(1) lookup during offline TLS 1.2 / 1.3
/// decryption. Directly consumes ``PcapNGDecryptionSecrets`` blocks extracted
/// by ``CaptureFileReader/decryptionSecrets``.
public struct SSLKeyLog: Sendable, Hashable {
    private struct LookupKey: Hashable, Sendable {
        let clientRandom: Data
        let label: SSLKeyLogLabel
    }

    public let entries: [SSLKeyLogEntry]
    private let table: [LookupKey: Data]

    public init(entries: [SSLKeyLogEntry]) {
        self.entries = entries
        var map: [LookupKey: Data] = [:]
        map.reserveCapacity(entries.count)
        for entry in entries {
            map[LookupKey(clientRandom: entry.clientRandom, label: entry.label)] = entry.secret
        }
        self.table = map
    }

    /// Parses key log lines from UTF-8 text (ignoring blank lines and `#` comments).
    public static func parse(_ text: String) -> SSLKeyLog {
        var entries: [SSLKeyLogEntry] = []
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 3,
                let label = SSLKeyLogLabel(rawValue: String(parts[0])),
                let random = decodeHex(parts[1]), random.count == 32,
                let secret = decodeHex(parts[2]), !secret.isEmpty
            else { continue }
            entries.append(SSLKeyLogEntry(label: label, clientRandom: random, secret: secret))
        }
        return SSLKeyLog(entries: entries)
    }

    /// Parses key log lines from raw UTF-8 `Data`.
    public static func parse(_ data: Data) -> SSLKeyLog {
        parse(String(decoding: data, as: UTF8.self))
    }

    /// Parses all TLS Key Log (`"TLSK"`) entries from pcapng Decryption Secrets Blocks.
    public static func parse(secrets: [PcapNGDecryptionSecrets]) -> SSLKeyLog {
        var combined: [SSLKeyLogEntry] = []
        for block in secrets where block.secretsType == PcapNGDecryptionSecrets.tlsKeyLogType {
            combined.append(contentsOf: parse(block.data).entries)
        }
        return SSLKeyLog(entries: combined)
    }

    /// Looks up the secret for a connection's 32-byte `ClientHello.random` and `label`.
    public func secret(forClientRandom clientRandom: Data, label: SSLKeyLogLabel) -> Data? {
        table[LookupKey(clientRandom: clientRandom, label: label)]
    }

    private static func decodeHex<S: StringProtocol>(_ hex: S) -> Data? {
        let chars = Array(hex.utf8)
        guard chars.count >= 2, chars.count % 2 == 0 else { return nil }
        var out = Data()
        out.reserveCapacity(chars.count / 2)
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 0x30...0x39: return c - 0x30
            case 0x41...0x46: return c - 0x41 + 10
            case 0x61...0x66: return c - 0x61 + 10
            default: return nil
            }
        }
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard let hi = nibble(chars[i]), let lo = nibble(chars[i + 1]) else { return nil }
            out.append((hi << 4) | lo)
        }
        return out
    }
}

// MARK: - TLS 1.3 Key Schedule & Record Decryption (RFC 8446 §7.3, §5.2)

/// Supported TLS 1.3 AEAD cipher algorithms for offline decryption.
public enum TLS13AEAD: Sendable, Hashable {
    case aes128GCM
    case aes256GCM
    case chacha20Poly1305
    case aes128CCM
    /// With a tag of only 8 bytes.
    case aes128CCM8

    public init?(cipherSuite: UInt16) {
        switch cipherSuite {
        case 0x1301: self = .aes128GCM
        case 0x1302: self = .aes256GCM
        case 0x1303: self = .chacha20Poly1305
        case 0x1304: self = .aes128CCM
        case 0x1305: self = .aes128CCM8
        default: return nil
        }
    }

    public var keyLength: Int {
        switch self {
        case .aes128GCM, .aes128CCM, .aes128CCM8: return 16
        case .aes256GCM, .chacha20Poly1305: return 32
        }
    }

    public var usesSHA384: Bool { self == .aes256GCM }
    public var tagLength: Int { self == .aes128CCM8 ? 8 : 16 }

    /// Opens and verifies sealed bytes. Returns nil if they do not match the tag.
    func open(_ text: Data, tag: Data, key: Data, nonce: [UInt8], authenticating aad: Data) -> Data? {
        TLS13AEADKey(self, key)?.open(text, tag: tag, nonce: nonce, authenticating: aad)
    }
}

// CryptoKit takes several times as long to read a nonce from an array as from its bytes.
extension AES.GCM.Nonce {
    fileprivate init(bytes: [UInt8]) throws { self = try bytes.withUnsafeBytes { try Self(data: $0) } }
}
extension ChaChaPoly.Nonce {
    fileprivate init(bytes: [UInt8]) throws { self = try bytes.withUnsafeBytes { try Self(data: $0) } }
}

/// A key that is ready for many packets.
///
/// Older SDKs do not mark `SymmetricKey` as sendable. It is a value that nothing here changes, so sharing it is safe.
struct TLS13AEADKey: @unchecked Sendable {
    private enum Cipher {
        case gcm(SymmetricKey)
        case chaCha(SymmetricKey)
        case ccm(AESBlockCipher)
    }
    private let cipher: Cipher

    /// Returns nil if the key has the wrong size.
    init?(_ aead: TLS13AEAD, _ key: Data) {
        guard key.count == aead.keyLength else { return nil }
        switch aead {
        case .aes128GCM, .aes256GCM: cipher = .gcm(SymmetricKey(data: key))
        case .chacha20Poly1305: cipher = .chaCha(SymmetricKey(data: key))
        case .aes128CCM, .aes128CCM8:
            guard let block = AESBlockCipher(key) else { return nil }
            cipher = .ccm(block)
        }
    }

    func open(_ text: Data, tag: Data, nonce: [UInt8], authenticating aad: Data) -> Data? {
        switch cipher {
        case .gcm(let key):
            guard let nonce = try? AES.GCM.Nonce(bytes: nonce),
                let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: text, tag: tag)
            else { return nil }
            return try? AES.GCM.open(box, using: key, authenticating: aad)
        case .chaCha(let key):
            guard let nonce = try? ChaChaPoly.Nonce(bytes: nonce),
                let box = try? ChaChaPoly.SealedBox(nonce: nonce, ciphertext: text, tag: tag)
            else { return nil }
            return try? ChaChaPoly.open(box, using: key, authenticating: aad)
        case .ccm(let block):
            return block.openCCM(text, tag: tag, nonce: nonce, authenticating: aad).map { Data($0) }
        }
    }
}

/// Derives several values from one secret. The start of the HMAC is the same for all of them.
struct HKDFExpansion {
    private enum Start {
        case sha256(HMAC<SHA256>)
        case sha384(HMAC<SHA384>)
    }
    private let start: Start

    init(secret: Data, usesSHA384: Bool) {
        let key = SymmetricKey(data: secret)
        start = usesSHA384 ? .sha384(HMAC<SHA384>(key: key)) : .sha256(HMAC<SHA256>(key: key))
    }

    /// `HKDF-Expand-Label` without its first argument (RFC 8446 §7.1).
    func label(_ label: String, context: Data = Data(), length: Int) -> Data {
        let name = "tls13 " + label
        var info = [UInt8]()
        info.reserveCapacity(5 + name.utf8.count + context.count)
        info += [UInt8(length >> 8 & 0xFF), UInt8(length & 0xFF), UInt8(name.utf8.count)]
        info += name.utf8
        info.append(UInt8(context.count))
        info += context
        switch start {
        case .sha256(let code): return Self.expand(code, info, length)
        case .sha384(let code): return Self.expand(code, info, length)
        }
    }

    private static func expand<Hash: HashFunction>(_ start: HMAC<Hash>, _ info: [UInt8], _ length: Int) -> Data {
        var output = Data()
        output.reserveCapacity(length)
        var previous: HMAC<Hash>.MAC?
        var counter: UInt8 = 1
        while output.count < length {
            var code = start
            previous?.withUnsafeBytes { code.update(data: $0) }
            code.update(data: info + [counter])
            let block = code.finalize()
            block.withUnsafeBytes { output.append(contentsOf: $0.prefix(length - output.count)) }
            previous = block
            counter &+= 1
        }
        return output
    }
}

/// The decrypted payload and inner record content type of a TLS 1.3
/// `TLSCiphertext` record (RFC 8446 §5.2).
public struct TLS13DecryptedRecord: Sendable, Equatable {
    /// Inner content type recovered after stripping trailing zero padding
    /// (e.g. `22` = handshake, `23` = application_data, `21` = alert).
    public let contentType: UInt8
    /// Plaintext bytes (padding and inner content-type byte removed).
    public let plaintext: Data
}

/// Stateless TLS 1.3 traffic key material (`key` + `iv`) derived from a single
/// `SSLKEYLOGFILE` traffic secret (e.g. `SERVER_HANDSHAKE_TRAFFIC_SECRET` or
/// `CLIENT_TRAFFIC_SECRET_0`), capable of decrypting TLS 1.3 records offline.
public struct TLS13TrafficKeys: Sendable, Equatable {
    public let aead: TLS13AEAD
    public let key: Data
    public let iv: Data

    /// Derives `key` and 12-byte `iv` via RFC 8446 §7.3 `HKDF-Expand-Label`.
    public init?(trafficSecret: Data, cipherSuite: UInt16) {
        guard let aead = TLS13AEAD(cipherSuite: cipherSuite) else { return nil }
        self.init(trafficSecret: trafficSecret, aead: aead)
    }

    /// Derives `key` and 12-byte `iv` via RFC 8446 §7.3 `HKDF-Expand-Label`.
    public init?(trafficSecret: Data, aead: TLS13AEAD) {
        let expectedLen = aead.usesSHA384 ? 48 : 32
        guard trafficSecret.count == expectedLen else { return nil }
        self.aead = aead
        self.key = Self.hkdfExpandLabel(
            prk: trafficSecret, label: "key", length: aead.keyLength, useSHA384: aead.usesSHA384)
        self.iv = Self.hkdfExpandLabel(
            prk: trafficSecret, label: "iv", length: 12, useSHA384: aead.usesSHA384)
    }

    /// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, "", Length)`.
    public static func hkdfExpandLabel(
        prk: Data, label: String, context: Data = Data(), length: Int, useSHA384: Bool = false
    ) -> Data {
        HKDFExpansion(secret: prk, usesSHA384: useSHA384).label(label, context: context, length: length)
    }

    /// Decrypts a TLS 1.3 `TLSCiphertext` ``TLSRecord`` at `sequenceNumber`.
    public func decryptRecord(_ record: TLSRecord, sequenceNumber: UInt64) -> TLS13DecryptedRecord? {
        guard record.isComplete else { return nil }
        return decryptRecord(
            contentType: record.contentType,
            legacyVersion: record.legacyVersion,
            ciphertext: record.fragment,
            sequenceNumber: sequenceNumber)
    }

    /// Decrypts a raw TLS 1.3 `TLSCiphertext` record body (`ciphertext + 16-byte tag`).
    public func decryptRecord(
        contentType: UInt8,
        legacyVersion: UInt16,
        ciphertext: Data,
        sequenceNumber: UInt64
    ) -> TLS13DecryptedRecord? {
        guard ciphertext.count > aead.tagLength else { return nil }  // ≥1 inner type byte + tag

        var nonceBytes = Array(iv)
        for i in 0..<8 {
            nonceBytes[11 - i] ^= UInt8((sequenceNumber >> (8 * i)) & 0xFF)
        }

        let len = UInt16(truncatingIfNeeded: ciphertext.count)
        let aad = Data([
            contentType,
            UInt8(legacyVersion >> 8), UInt8(legacyVersion & 0xFF),
            UInt8(len >> 8), UInt8(len & 0xFF),
        ])

        let bodyEnd = ciphertext.endIndex - aead.tagLength
        let ct = ciphertext[ciphertext.startIndex..<bodyEnd]
        let tag = ciphertext[bodyEnd..<ciphertext.endIndex]

        guard let innerPlaintext = aead.open(ct, tag: tag, key: key, nonce: nonceBytes, authenticating: aad) else {
            return nil
        }

        // RFC 8446 §5.4: strip trailing zero padding; last non-zero byte is inner content type.
        var end = innerPlaintext.endIndex
        while end > innerPlaintext.startIndex {
            let prev = innerPlaintext.index(before: end)
            let byte = innerPlaintext[prev]
            if byte != 0 {
                return TLS13DecryptedRecord(
                    contentType: byte,
                    plaintext: Data(innerPlaintext[innerPlaintext.startIndex..<prev]))
            }
            end = prev
        }
        return nil
    }
}

// MARK: - TLS 1.2 PRF Key Expansion & AEAD Record Decryption (RFC 5246 §5, §6.2.3.3)

/// Supported TLS 1.2 AEAD cipher suites for offline decryption.
public enum TLS12AEAD: Sendable, Hashable {
    case aes128GCM(useSHA384: Bool)
    case aes256GCM(useSHA384: Bool)
    case chacha20Poly1305

    public init?(cipherSuite: UInt16) {
        switch cipherSuite {
        // The suites of each cipher differ only in how the sides agree on a secret and prove who they
        // are. RFC 5288, RFC 5289, RFC 5487 and RFC 8442 list them.
        case 0x009C, 0x009E, 0x00A0, 0x00A2, 0x00A4, 0x00A6, 0x00A8, 0x00AA, 0x00AC, 0xC02B, 0xC02D, 0xC02F, 0xC031,
            0xC0B0, 0xD001:
            self = .aes128GCM(useSHA384: false)
        case 0x009D, 0x009F, 0x00A1, 0x00A3, 0x00A5, 0x00A7, 0x00A9, 0x00AB, 0x00AD, 0xC02C, 0xC02E, 0xC030, 0xC032,
            0xC0B1, 0xD002:
            self = .aes256GCM(useSHA384: true)
        case 0xCCA8...0xCCAE:
            self = .chacha20Poly1305
        default:
            return nil
        }
    }

    public var keyLength: Int {
        switch self {
        case .aes128GCM: return 16
        case .aes256GCM, .chacha20Poly1305: return 32
        }
    }

    /// Implicit IV length (4 bytes for RFC 5288 AES-GCM; 12 bytes for RFC 7905 ChaCha20).
    public var ivLength: Int {
        switch self {
        case .aes128GCM, .aes256GCM: return 4
        case .chacha20Poly1305: return 12
        }
    }

    public var usesSHA384: Bool {
        switch self {
        case .aes128GCM(let s), .aes256GCM(let s): return s
        case .chacha20Poly1305: return false
        }
    }
}

/// Stateless TLS 1.2 key block derived from `CLIENT_RANDOM` master secret +
/// client/server randoms (RFC 5246 §6.3), with AEAD record decryption.
public struct TLS12KeyBlock: Sendable, Equatable {
    public let aead: TLS12AEAD
    public let clientWriteKey: Data
    public let serverWriteKey: Data
    public let clientWriteIV: Data
    public let serverWriteIV: Data

    /// Derives TLS 1.2 traffic keys from a 48-byte `masterSecret` (from
    /// `SSLKeyLogLabel.clientRandom`), 32-byte `clientRandom`, and 32-byte
    /// `serverRandom`.
    public static func derive(
        masterSecret: Data,
        clientRandom: Data,
        serverRandom: Data,
        cipherSuite: UInt16
    ) -> TLS12KeyBlock? {
        guard let aead = TLS12AEAD(cipherSuite: cipherSuite),
            masterSecret.count == 48,
            clientRandom.count == 32,
            serverRandom.count == 32
        else { return nil }

        let total = 2 * aead.keyLength + 2 * aead.ivLength
        var seed = Data()
        seed.reserveCapacity(64)
        seed.append(serverRandom)
        seed.append(clientRandom)

        let block = prf(
            secret: masterSecret, label: "key expansion", seed: seed,
            outputLength: total, useSHA384: aead.usesSHA384)
        var offset = block.startIndex
        let cKey = Data(block[offset..<(offset + aead.keyLength)]); offset += aead.keyLength
        let sKey = Data(block[offset..<(offset + aead.keyLength)]); offset += aead.keyLength
        let cIV = Data(block[offset..<(offset + aead.ivLength)]); offset += aead.ivLength
        let sIV = Data(block[offset..<(offset + aead.ivLength)])

        return TLS12KeyBlock(
            aead: aead,
            clientWriteKey: cKey,
            serverWriteKey: sKey,
            clientWriteIV: cIV,
            serverWriteIV: sIV)
    }

    /// RFC 5246 §5 TLS 1.2 Pseudorandom Function (`P_SHA256` / `P_SHA384`).
    public static func prf(
        secret: Data, label: String, seed: Data, outputLength: Int, useSHA384: Bool = false
    ) -> Data {
        var labelAndSeed = Data(label.utf8)
        labelAndSeed.append(seed)
        let key = SymmetricKey(data: secret)

        func hmac(_ input: Data) -> Data {
            if useSHA384 {
                return Data(HMAC<SHA384>.authenticationCode(for: input, using: key))
            }
            return Data(HMAC<SHA256>.authenticationCode(for: input, using: key))
        }

        var out = Data()
        out.reserveCapacity(outputLength)
        var a = hmac(labelAndSeed)  // A(1) = HMAC(secret, seed)
        while out.count < outputLength {
            var blockInput = Data()
            blockInput.append(a)
            blockInput.append(labelAndSeed)
            out.append(hmac(blockInput))
            a = hmac(a)
        }
        return Data(out.prefix(outputLength))
    }

    /// Decrypts a TLS 1.2 AEAD ``TLSRecord`` for the given direction and 64-bit
    /// record sequence number.
    public func decryptRecord(
        _ record: TLSRecord, sequenceNumber: UInt64, isClient: Bool
    ) -> Data? {
        guard record.isComplete else { return nil }
        return decryptRecord(
            contentType: record.contentType,
            version: record.legacyVersion,
            fragment: record.fragment,
            sequenceNumber: sequenceNumber,
            isClient: isClient)
    }

    /// Decrypts a raw TLS 1.2 AEAD record fragment.
    public func decryptRecord(
        contentType: UInt8,
        version: UInt16,
        fragment: Data,
        sequenceNumber: UInt64,
        isClient: Bool
    ) -> Data? {
        let writeKey = isClient ? clientWriteKey : serverWriteKey
        let writeIV = isClient ? clientWriteIV : serverWriteIV

        var aad = Data()
        aad.reserveCapacity(13)
        for shift in stride(from: 56, through: 0, by: -8) {
            aad.append(UInt8((sequenceNumber >> shift) & 0xFF))
        }
        aad.append(contentType)
        aad.append(UInt8(version >> 8))
        aad.append(UInt8(version & 0xFF))

        switch aead {
        case .aes128GCM, .aes256GCM:
            // RFC 5288: fragment = explicit_nonce(8) || ciphertext || tag(16)
            guard fragment.count >= 24 else { return nil }
            let base = fragment.startIndex
            let explicitNonce = fragment[base..<(base + 8)]
            let ctStart = base + 8
            let tagStart = fragment.endIndex - 16
            let ct = fragment[ctStart..<tagStart]
            let tag = fragment[tagStart..<fragment.endIndex]
            let plainLen = UInt16(truncatingIfNeeded: ct.count)
            aad.append(UInt8(plainLen >> 8))
            aad.append(UInt8(plainLen & 0xFF))

            var nonceBytes = Data()
            nonceBytes.reserveCapacity(12)
            nonceBytes.append(writeIV)
            nonceBytes.append(explicitNonce)
            guard let nonce = try? AES.GCM.Nonce(data: nonceBytes),
                let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
                let plain = try? AES.GCM.open(
                    box, using: SymmetricKey(data: writeKey), authenticating: aad)
            else { return nil }
            return plain

        case .chacha20Poly1305:
            // RFC 7905: fragment = ciphertext || tag(16); nonce = writeIV XOR seq
            guard fragment.count >= 16 else { return nil }
            let tagStart = fragment.endIndex - 16
            let ct = fragment[fragment.startIndex..<tagStart]
            let tag = fragment[tagStart..<fragment.endIndex]
            let plainLen = UInt16(truncatingIfNeeded: ct.count)
            aad.append(UInt8(plainLen >> 8))
            aad.append(UInt8(plainLen & 0xFF))

            var nonceBytes = Array(writeIV)
            for i in 0..<8 {
                nonceBytes[11 - i] ^= UInt8((sequenceNumber >> (8 * i)) & 0xFF)
            }
            guard let nonce = try? ChaChaPoly.Nonce(bytes: nonceBytes),
                let box = try? ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
                let plain = try? ChaChaPoly.open(
                    box, using: SymmetricKey(data: writeKey), authenticating: aad)
            else { return nil }
            return plain
        }
    }
}
