import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// One decrypted QUIC `CRYPTO` frame (type `0x06`) carrying a slice of the
/// TLS 1.3 handshake byte stream at `offset`.
///
/// Exposed independently of complete ClientHello parsing so downstream
/// reassemblers (such as SwiftFlow) can reassemble multi-datagram ClientHellos
/// (e.g. hybrid post-quantum `X25519MLKEM768` key shares) without duplicating
/// HKDF, AES-GCM, or header-protection logic.
public struct QUICCryptoFragment: Sendable, Hashable {
    public let offset: Int
    public let data: Data

    public init(offset: Int, data: Data) {
        self.offset = offset
        self.data = data
    }
}

/// The result of decrypting a QUIC v1/v2 Client or Server Initial packet.
///
/// Note on negotiated ALPN in QUIC: per RFC 9001 §4.1.3, the server sends its
/// `TLSServerHello` (negotiated cipher suite, version, `key_share`) in the
/// Server Initial packet, whereas TLS `EncryptedExtensions` (which carries
/// negotiated ALPN) is sent in a **Handshake** packet encrypted under the
/// ECDHE-derived `SERVER_HANDSHAKE_TRAFFIC_SECRET` (decryptable offline via
/// ``SSLKeyLog`` / ``TLS13TrafficKeys``).
public struct QUICDecryptedInitial: Sendable {
    public let packetNumber: UInt64
    public let plaintext: Data
    public let cryptoFragments: [QUICCryptoFragment]
    public let clientHello: TLSClientHello?
    public let serverHello: TLSServerHello?

    /// QUIC JA4 fingerprint (`q13d...`), when a ClientHello was recovered.
    public var ja4: String? { clientHello?.ja4(transport: .quic) }

    /// QUIC JA4S fingerprint (`q13...`), when a ServerHello was recovered.
    public var ja4s: String? { serverHello?.ja4s(transport: .quic) }
}

/// A QUIC long-header packet (RFC 9000 / RFC 9001 / RFC 9369).
///
/// For QUIC v1 (`0x00000001`) and v2 (`0x6b3343cf`) Initial packets, the
/// decoder automatically derives the RFC 9001 / RFC 9369 initial keys from the
/// Destination Connection ID, removes header protection, decrypts the payload,
/// exposes all decrypted ``cryptoFragments`` (even if a ClientHello spans
/// multiple datagrams), and parses any complete embedded TLS 1.3 `ClientHello` —
/// exposing ``serverName``, ``clientHello``, ``quicTransportParameters``, ``cyu``,
/// and the QUIC ``ja4`` fingerprint (`q13d...`).
public struct QUIC: Layer {
    public static let layerType = LayerType.quic

    public enum PacketType: String, Sendable, Hashable {
        case versionNegotiation
        case initial
        case zeroRTT
        case handshake
        case retry
    }

    public let packetType: PacketType
    /// The 32-bit QUIC version (`0x00000001` = v1, `0x6b3343cf` = v2, `0` = Version Negotiation).
    public let version: UInt32
    /// Destination Connection ID.
    public let destinationConnectionID: Data
    /// Source Connection ID.
    public let sourceConnectionID: Data
    /// Initial packet token, if present.
    public let token: Data
    /// Decrypted `CRYPTO` frame fragments from an Initial packet, preserved
    /// even when ``clientHello`` is `nil` (e.g. split across UDP datagrams).
    public let cryptoFragments: [QUICCryptoFragment]
    /// Parsed TLS 1.3 ClientHello decrypted from an Initial packet's `CRYPTO` frames, if any.
    public let clientHello: TLSClientHello?

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// The SNI hostname from the decrypted ClientHello, if present.
    public var serverName: String? { clientHello?.serverName }

    /// The QUIC JA4 fingerprint (`q13d...`), if a ClientHello was decrypted.
    public var ja4: String? { clientHello?.ja4(transport: .quic) }

    /// Decoded QUIC transport parameters (TLS extension `0x0039`), if present.
    public var quicTransportParameters: QUICTransportParameters? {
        clientHello?.quicTransportParameters
    }

    /// CYU fingerprint hash derived from QUIC version + ordered transport parameter IDs.
    public var cyu: String? {
        clientHello?.quicTransportParameters?.cyu(version: version)
    }

    /// Human-readable QUIC version name (`"QUIC v1"`, `"QUIC v2"`,
    /// `"Version Negotiation"`, or lowercase hex).
    public var versionName: String {
        switch version {
        case QUICDecoder.version1: return "QUIC v1"
        case QUICDecoder.version2: return "QUIC v2"
        case 0: return "Version Negotiation"
        default: return String(format: "0x%08x", version)
        }
    }

    /// Lowercase hex encoding of ``destinationConnectionID``.
    public var destinationConnectionIDHex: String {
        LowercaseHex.string(destinationConnectionID)
    }

    /// Lowercase hex encoding of ``sourceConnectionID``.
    public var sourceConnectionIDHex: String {
        LowercaseHex.string(sourceConnectionID)
    }
}

/// Decodes QUIC long-header packets and decrypts v1/v2 Initial packets to
/// recover the embedded TLS 1.3 ClientHello.
public struct QUICDecoder: LayerDecoder {
    public static let version1: UInt32 = 0x0000_0001
    public static let version2: UInt32 = 0x6B33_43CF

    // RFC 9001 §5.2 (v1) and RFC 9369 §5 (v2) fixed initial salts.
    static let v1InitialSalt = Data([
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A,
    ])
    static let v2InitialSalt = Data([
        0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB, 0x81, 0x93,
        0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB, 0xF9, 0xBD, 0x2E, 0xD9,
    ])

    public init() {}

    /// Heuristic check for UDP routing: Long Header form bit (0x80) set and
    /// a recognized QUIC version (v1, v2, or Version Negotiation with fixed bit
    /// or version 0).
    public static func looksLikeQUICLongHeader(_ data: Data) -> Bool {
        guard data.count >= 7 else { return false }
        let b = data.startIndex
        let first = data[b]
        guard (first & 0x80) != 0 else { return false }
        let version =
            UInt32(data[b + 1]) << 24 | UInt32(data[b + 2]) << 16
            | UInt32(data[b + 3]) << 8 | UInt32(data[b + 4])
        if version == 0 { return true }  // Version Negotiation
        guard (first & 0x40) != 0 else { return false }  // Fixed bit must be 1 for v1/v2
        return version == version1 || version == version2
    }

    /// Whether a datagram starts with a QUIC long header. On other ports than
    /// 443, this also looks at the lengths of the connection IDs, and takes a
    /// Version Negotiation packet only if it offers a version of QUIC.
    static func looksLikeQUIC(_ data: Data, onItsPort: Bool) -> Bool {
        // Nearly all other traffic stops at the first byte.
        guard let first = data.first, first & 0x80 != 0, looksLikeQUICLongHeader(data) else { return false }
        return onItsPort || data.withUnsafeBytes { bytes in
            var end = 5
            for _ in 0..<2 {
                guard end < bytes.count, bytes[end] <= 20 else { return false }
                end += 1 + Int(bytes[end])
            }
            guard end < bytes.count else { return false }
            guard bytes[1] | bytes[2] | bytes[3] | bytes[4] == 0 else { return true }
            guard (bytes.count - end) % 4 == 0 else { return false }
            return stride(from: end, to: bytes.count, by: 4).contains { place in
                let version = UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: place, as: UInt32.self))
                return version == version1 || version == version2
            }
        }
    }

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let firstByte = try reader.readUInt8()
        guard (firstByte & 0x80) != 0 else {
            throw DecodingError.malformed("not a QUIC long-header packet")
        }
        let version = try reader.readUInt32()
        // Only v1 and v2 limit connection IDs to 20 bytes; Version Negotiation
        // can carry longer ones for other versions (RFC 9000 §17.2, §17.2.1).
        let maxCIDLength = (version == Self.version1 || version == Self.version2) ? 20 : 255
        let dcidLen = Int(try reader.readUInt8())
        guard dcidLen <= maxCIDLength else {
            throw DecodingError.malformed("QUIC DCID length \(dcidLen) > 20")
        }
        let dcid = try reader.readBytes(dcidLen)
        let scidLen = Int(try reader.readUInt8())
        guard scidLen <= maxCIDLength else {
            throw DecodingError.malformed("QUIC SCID length \(scidLen) > 20")
        }
        let scid = try reader.readBytes(scidLen)

        let packetType: QUIC.PacketType
        if version == 0 {
            packetType = .versionNegotiation
        } else {
            let rawType = (firstByte >> 4) & 0x03
            if version == Self.version2 {
                switch rawType {
                case 0: packetType = .retry
                case 1: packetType = .initial
                case 2: packetType = .zeroRTT
                default: packetType = .handshake
                }
            } else {
                switch rawType {
                case 0: packetType = .initial
                case 1: packetType = .zeroRTT
                case 2: packetType = .handshake
                default: packetType = .retry
                }
            }
        }

        var token = Data()
        var cryptoFragments: [QUICCryptoFragment] = []
        var clientHello: TLSClientHello?

        if packetType == .initial, (version == Self.version1 || version == Self.version2) {
            if let tokenLen = Self.readVarInt(&reader),
                tokenLen <= UInt64(reader.remaining),
                let tokenBytes = try? reader.readBytes(Int(tokenLen))
            {
                token = tokenLen > 0 ? Data(tokenBytes) : Data()
                if let payloadLen = Self.readVarInt(&reader) {
                    let pnOffset = reader.bytesRead
                    let packetEnd = pnOffset + Int(min(payloadLen, UInt64(reader.remaining)))
                    if packetEnd <= data.count,
                        Self.mayBeFromClient(dcid: dcid, token: token),
                        let decrypted = Self.decryptInitial(
                            packet: data[data.startIndex..<(data.startIndex + packetEnd)],
                            pnOffset: pnOffset,
                            dcid: dcid,
                            version: version,
                            isClient: true)
                    {
                        cryptoFragments = decrypted.cryptoFragments
                        clientHello = decrypted.clientHello
                    }
                }
            }
        }

        let layer = QUIC(
            packetType: packetType,
            version: version,
            destinationConnectionID: Data(dcid),
            sourceConnectionID: Data(scid),
            token: token,
            cryptoFragments: cryptoFragments,
            clientHello: clientHello,
            bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }

    /// Whether an Initial can have been sent by a client whose keys come from
    /// the packet's own Destination Connection ID, which is all that can be
    /// tried on one packet.
    ///
    /// Such a client chose the ID itself, at least 8 bytes long (RFC 9000
    /// §7.2), or was given it in a Retry and then sends the Retry's token.
    /// The replies of a server to a client with a short (often empty)
    /// connection ID fail both, and there is no need to try decrypting them.
    private static func mayBeFromClient(dcid: Data, token: Data) -> Bool {
        dcid.count >= 8 || !token.isEmpty
    }

    // MARK: - RFC 9000 §16 Variable-Length Integers

    static func readVarInt(_ reader: inout ByteReader) -> UInt64? {
        guard let first = try? reader.readUInt8() else { return nil }
        let prefix = first >> 6
        var value = UInt64(first & 0x3F)
        let extraBytes = (1 << prefix) - 1
        for _ in 0..<extraBytes {
            guard let byte = try? reader.readUInt8() else { return nil }
            value = (value << 8) | UInt64(byte)
        }
        return value
    }

    // MARK: - RFC 9001 / RFC 9369 Initial Decryption

    /// HMAC-SHA256 (RFC 2104) of a message that fits one hash block, with a key
    /// that does too, padded with zeros. An Initial takes five of these, and
    /// two plain hashes cost less than half of setting up an `HMAC` value.
    private static func hmac(_ message: SIMD64<UInt8>, count: Int, key: SIMD64<UInt8>) -> SIMD32<UInt8> {
        func hash(_ first: SIMD64<UInt8>, _ second: SIMD64<UInt8>, count: Int) -> SIMD32<UInt8> {
            withUnsafeBytes(of: (first, second)) { blocks in
                var hash = SHA256()
                hash.update(bufferPointer: UnsafeRawBufferPointer(rebasing: blocks[..<(64 + count)]))
                return hash.finalize().withUnsafeBytes { $0.loadUnaligned(as: SIMD32<UInt8>.self) }
            }
        }
        let inner = hash(key ^ SIMD64(repeating: 0x36), message, count: count)
        return hash(key ^ SIMD64(repeating: 0x5C), padded(inner), count: 32)
    }

    private static func padded(_ secret: SIMD32<UInt8>) -> SIMD64<UInt8> {
        SIMD64(lowHalf: secret, highHalf: .zero)
    }

    /// What HKDF-Expand (RFC 5869 §2.3) hashes to derive one secret: a TLS 1.3
    /// HkdfLabel with an empty context, then the counter of the first block.
    private struct ExpandLabel {
        private var message = SIMD64<UInt8>.zero
        private var count = 0

        init(_ label: StaticString, length: UInt8) {
            // length(2), label length(1), "tls13 " + label, context length(1).
            let name = UnsafeBufferPointer(start: label.utf8Start, count: label.utf8CodeUnitCount)
            append([0, length, UInt8(6 + name.count)])
            append("tls13 ".utf8)
            append(name)
            append([0, 1])
        }

        private mutating func append(_ bytes: some Sequence<UInt8>) {
            for byte in bytes {
                message[count] = byte
                count += 1
            }
        }

        func expand(_ secret: SIMD32<UInt8>) -> SIMD32<UInt8> {
            QUICDecoder.hmac(message, count: count, key: QUICDecoder.padded(secret))
        }
    }

    /// What differs between QUIC v1 (RFC 9001 §5.2) and v2 (RFC 9369 §3.3) in
    /// deriving Initial keys.
    private struct InitialKeySchedule {
        let salt: SIMD64<UInt8>
        let key: ExpandLabel
        let iv: ExpandLabel
        let hp: ExpandLabel

        init(salt: Data, key: StaticString, iv: StaticString, hp: StaticString) {
            var padded = SIMD64<UInt8>.zero
            for (index, byte) in salt.enumerated() { padded[index] = byte }
            self.salt = padded
            self.key = ExpandLabel(key, length: 16)
            self.iv = ExpandLabel(iv, length: 12)
            self.hp = ExpandLabel(hp, length: 16)
        }

        static let v1 = InitialKeySchedule(salt: v1InitialSalt, key: "quic key", iv: "quic iv", hp: "quic hp")
        static let v2 = InitialKeySchedule(salt: v2InitialSalt, key: "quicv2 key", iv: "quicv2 iv", hp: "quicv2 hp")
        static let clientSecret = ExpandLabel("client in", length: 32)
        static let serverSecret = ExpandLabel("server in", length: 32)
    }

    /// Initial packet protection keys. Only the first 12 bytes of `iv` count.
    private struct InitialKeys {
        let key: SIMD16<UInt8>
        let iv: SIMD16<UInt8>
        let hp: SIMD16<UInt8>

        init(dcid: Data, version: UInt32, isClient: Bool) {
            let schedule: InitialKeySchedule = version == version2 ? .v2 : .v1
            // HKDF-Extract (RFC 5869 §2.2) is an HMAC keyed with the salt.
            let initial: SIMD32<UInt8>
            if dcid.count <= 64 {
                var message = SIMD64<UInt8>.zero
                for (index, byte) in dcid.enumerated() { message[index] = byte }
                initial = hmac(message, count: dcid.count, key: schedule.salt)
            } else {  // longer than any connection ID, but callers can pass what they like
                let salt = version == version2 ? v2InitialSalt : v1InitialSalt
                initial = HMAC<SHA256>.authenticationCode(for: dcid, using: SymmetricKey(data: salt))
                    .withUnsafeBytes { $0.loadUnaligned(as: SIMD32<UInt8>.self) }
            }
            let secret = (isClient ? InitialKeySchedule.clientSecret : InitialKeySchedule.serverSecret).expand(initial)
            key = schedule.key.expand(secret).lowHalf
            iv = schedule.iv.expand(secret).lowHalf
            hp = schedule.hp.expand(secret).lowHalf
        }
    }

    /// Derives RFC 9001 / RFC 9369 Initial packet keys (`key`, `iv`, `hp`) from
    /// the client's original Destination Connection ID.
    ///
    /// - Parameters:
    ///   - dcid: Client's original Destination Connection ID.
    ///   - version: QUIC version (`version1` or `version2`).
    ///   - isClient: `true` for `"client in"` keys; `false` for `"server in"` keys.
    public static func deriveInitialKeys(
        dcid: Data, version: UInt32, isClient: Bool = true
    ) -> (key: Data, iv: Data, hp: Data) {
        let keys = InitialKeys(dcid: dcid, version: version, isClient: isClient)
        func bytes(_ value: SIMD16<UInt8>, count: Int) -> Data { withUnsafeBytes(of: value) { Data($0[..<count]) } }
        return (key: bytes(keys.key, count: 16), iv: bytes(keys.iv, count: 12), hp: bytes(keys.hp, count: 16))
    }

    /// Decrypts a QUIC v1/v2 Server Initial packet using the client's original
    /// Destination Connection ID (`clientDCID`), recovering decrypted `CRYPTO`
    /// fragments, `TLSServerHello`, and QUIC JA4S (`q13...`).
    ///
    /// Supports coalesced UDP datagrams: only the leading Initial packet is
    /// decrypted using its declared `Length` field.
    public static func decryptServerInitial(
        packet: Data,
        clientDCID: Data,
        version expectedVersion: UInt32? = nil
    ) -> QUICDecryptedInitial? {
        var reader = ByteReader(packet)
        guard let firstByte = try? reader.readUInt8(), (firstByte & 0xC0) == 0xC0,
            let version = try? reader.readUInt32(),
            version == version1 || version == version2
        else { return nil }
        if let expectedVersion, version != expectedVersion { return nil }

        let rawType = (firstByte >> 4) & 0x03
        let isInitial = (version == version2) ? (rawType == 1) : (rawType == 0)
        guard isInitial else { return nil }

        guard let dcidLen = try? reader.readUInt8(), dcidLen <= 20,
            (try? reader.skip(Int(dcidLen))) != nil,
            let scidLen = try? reader.readUInt8(), scidLen <= 20,
            (try? reader.skip(Int(scidLen))) != nil,
            let tokenLen = readVarInt(&reader), tokenLen <= UInt64(reader.remaining),
            (try? reader.skip(Int(tokenLen))) != nil,
            let payloadLen = readVarInt(&reader)
        else { return nil }

        let pnOffset = reader.bytesRead
        let packetEnd = pnOffset + Int(min(payloadLen, UInt64(reader.remaining)))
        guard packetEnd <= packet.count else { return nil }

        return decryptInitial(
            packet: packet[packet.startIndex..<(packet.startIndex + packetEnd)],
            pnOffset: pnOffset,
            dcid: clientDCID,
            version: version,
            isClient: false)
    }

    private static func decryptInitial(
        packet: Data, pnOffset: Int, dcid: Data, version: UInt32, isClient: Bool
    ) -> QUICDecryptedInitial? {
        // Need at least 4 bytes for PN + 16 bytes for header-protection sample.
        guard pnOffset + 20 <= packet.count else { return nil }
        let keys = InitialKeys(dcid: dcid, version: version, isClient: isClient)

        // Remove header protection (RFC 9001 §5.4.1).
        let sampleStart = pnOffset + 4
        let sample = packet.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: sampleStart, as: SIMD16<UInt8>.self) }
        let mask = AES128Block.encrypt(sample, key: keys.hp)
        let base = packet.startIndex
        let unmaskedFirst = packet[base] ^ (mask[0] & 0x0F)
        let pnLength = Int(unmaskedFirst & 0x03) + 1
        let ciphertextStart = pnOffset + pnLength
        // AES-128-GCM tag is 16 bytes.
        guard ciphertextStart + 16 <= packet.count else { return nil }

        var header = Data(packet[base..<(base + ciphertextStart)])
        header[0] = unmaskedFirst
        // The nonce is the IV XOR the big-endian packet number (RFC 9001 §5.3).
        var nonceBytes = keys.iv
        var packetNumber: UInt64 = 0
        for i in 0..<pnLength {
            let unmasked = header[pnOffset + i] ^ mask[1 + i]
            header[pnOffset + i] = unmasked
            nonceBytes[12 - pnLength + i] ^= unmasked
            packetNumber = (packetNumber << 8) | UInt64(unmasked)
        }

        let tagStart = packet.endIndex - 16
        guard let nonce = try? withUnsafeBytes(of: nonceBytes, {
                try AES.GCM.Nonce(data: UnsafeRawBufferPointer(rebasing: $0[..<12]))
            }),
            let sealedBox = try? AES.GCM.SealedBox(
                nonce: nonce, ciphertext: packet[(base + ciphertextStart)..<tagStart], tag: packet[tagStart...]),
            let plaintext = try? AES.GCM.open(
                sealedBox, using: withUnsafeBytes(of: keys.key) { SymmetricKey(data: $0) }, authenticating: header)
        else { return nil }

        let fragments = extractCryptoFragments(from: plaintext)
        let stream = assembleContiguousCrypto(from: fragments)
        let clientHello = isClient ? stream.flatMap(parseClientHelloFromCrypto) : nil
        let serverHello = !isClient ? stream.flatMap(parseServerHelloFromCrypto) : nil

        return QUICDecryptedInitial(
            packetNumber: packetNumber,
            plaintext: plaintext,
            cryptoFragments: fragments,
            clientHello: clientHello,
            serverHello: serverHello)
    }

    /// Walks decrypted QUIC Initial frames and extracts all `CRYPTO` (`0x06`)
    /// frame fragments, accurately skipping `PADDING` (`0x00`), `PING` (`0x01`),
    /// `ACK` / `ACK_ECN` (`0x02`/`0x03`), and `CONNECTION_CLOSE` (`0x1c`/`0x1d`)
    /// frames, and halting cleanly on any unknown frame type.
    static func extractCryptoFragments(from plaintext: Data) -> [QUICCryptoFragment] {
        var fragments: [QUICCryptoFragment] = []
        plaintext.withUnsafeBytes { bytes in
            var cursor = 0
            let count = bytes.count
            let base = plaintext.startIndex

            @inline(__always)
            func nextVarInt() -> UInt64? {
                guard cursor < count else { return nil }
                let first = bytes[cursor]
                let extra = (1 << (first >> 6)) - 1
                guard cursor + extra < count else { return nil }
                var value = UInt64(first & 0x3F)
                cursor += 1
                for _ in 0..<extra {
                    value = (value << 8) | UInt64(bytes[cursor])
                    cursor += 1
                }
                return value
            }

            frameLoop: while cursor < count {
                // PADDING fills most of a client's first datagram.
                while cursor + 8 <= count, bytes.loadUnaligned(fromByteOffset: cursor, as: UInt64.self) == 0 {
                    cursor += 8
                }
                while cursor < count, bytes[cursor] == 0 { cursor += 1 }
                guard let frameType = nextVarInt() else { break frameLoop }
                switch frameType {
                case 0x00, 0x01:  // PADDING (in a longer encoding), PING
                    continue
                case 0x02, 0x03:  // ACK / ACK_ECN (RFC 9000 §19.3)
                    guard nextVarInt() != nil,
                        nextVarInt() != nil,
                        let ackRangeCount = nextVarInt(),
                        ackRangeCount <= 4096,
                        nextVarInt() != nil
                    else { break frameLoop }
                    for _ in 0..<ackRangeCount {
                        guard nextVarInt() != nil, nextVarInt() != nil else { break frameLoop }
                    }
                    if frameType == 0x03 {
                        guard nextVarInt() != nil, nextVarInt() != nil, nextVarInt() != nil else { break frameLoop }
                    }
                case 0x06:  // CRYPTO (RFC 9000 §19.6)
                    guard let offset = nextVarInt(),
                        let length = nextVarInt(),
                        offset <= 65_536, length <= UInt64(count - cursor)
                    else { break frameLoop }
                    let len = Int(length)
                    let slice = plaintext[(base + cursor)..<(base + cursor + len)]
                    cursor += len
                    fragments.append(QUICCryptoFragment(offset: Int(offset), data: slice))
                case 0x1C:  // CONNECTION_CLOSE (transport, RFC 9000 §19.19)
                    guard nextVarInt() != nil,
                        nextVarInt() != nil,
                        let reasonLen = nextVarInt(),
                        reasonLen <= UInt64(count - cursor)
                    else { break frameLoop }
                    cursor += Int(reasonLen)
                case 0x1D:  // CONNECTION_CLOSE (application, RFC 9000 §19.19)
                    guard nextVarInt() != nil,
                        let reasonLen = nextVarInt(),
                        reasonLen <= UInt64(count - cursor)
                    else { break frameLoop }
                    cursor += Int(reasonLen)
                default:
                    break frameLoop
                }
            }
        }
        return fragments
    }

    private static func assembleContiguousCrypto(from fragments: [QUICCryptoFragment]) -> Data? {
        guard let first = fragments.first else { return nil }
        if fragments.count == 1 { return first.offset == 0 && !first.data.isEmpty ? first.data : nil }
        let sorted = fragments.sorted { $0.offset < $1.offset }
        var stream = Data()
        for chunk in sorted {
            if chunk.offset == stream.count {
                stream.append(chunk.data)
            } else if chunk.offset < stream.count {
                let overlap = stream.count - chunk.offset
                if overlap < chunk.data.count {
                    stream.append(chunk.data.dropFirst(overlap))
                }
            } else {
                break  // gap in CRYPTO stream
            }
        }
        return stream.isEmpty ? nil : stream
    }

    private static func parseClientHelloFromCrypto(_ crypto: Data) -> TLSClientHello? {
        guard crypto.count >= 4 else { return nil }
        return crypto.withByteReader { reader in
            guard reader.nextUInt8() == 1, let length = reader.nextUInt24(), length <= reader.remaining,
                let body = try? reader.readBytes(of: crypto, length) else { return nil }
            return TLSClientHello.parse(body)
        }
    }

    private static func parseServerHelloFromCrypto(_ crypto: Data) -> TLSServerHello? {
        var reader = ByteReader(crypto)
        var serverHello: TLSServerHello?
        while reader.remaining >= 4 {
            guard let msgType = try? reader.readUInt8(),
                let length = try? reader.readUInt24(),
                length <= reader.remaining,
                let body = try? reader.readBytes(Int(length))
            else { break }
            if msgType == 2 {
                if serverHello == nil || serverHello?.isHelloRetryRequest == true {
                    if let parsed = TLSServerHello.parse(body) {
                        serverHello = parsed
                    }
                }
            }
        }
        return serverHello
    }
}

// MARK: - Minimal AES-128 single-block encryption (FIPS 197) for QUIC header protection

/// Single-block AES-128 encryption used exclusively to compute the 16-byte
/// QUIC header-protection mask (`AES-ECB(hp_key, sample)`), since Apple
/// CryptoKit / swift-crypto do not expose raw AES-ECB.
enum AES128Block {
    static let sbox: [UInt8] = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ]

    /// SubBytes and MixColumns of the first byte of a column in one step
    /// (FIPS 197 §5.1); the other three bytes use the same words, rotated.
    private static let columns: [UInt32] = sbox.map { s in
        let s = UInt32(s)
        let doubled = (s << 1) ^ (s & 0x80 != 0 ? 0x11B : 0)
        return doubled << 24 | s << 16 | s << 8 | (s ^ doubled)
    }

    /// The S-box applied to one byte of each word, in the order of ShiftRows.
    @inline(__always)
    static func substitute(
        _ sbox: UnsafeBufferPointer<UInt8>, _ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32
    ) -> UInt32 {
        UInt32(sbox[Int(a >> 24)]) << 24 | UInt32(sbox[Int(b >> 16 & 0xFF)]) << 16
            | UInt32(sbox[Int(c >> 8 & 0xFF)]) << 8 | UInt32(sbox[Int(d & 0xFF)])
    }

    /// Encrypts `state`, which has the first round key already. `nextKey` gives the keys of the
    /// other rounds in order.
    @inline(__always)
    static func encrypt(
        _ state: SIMD4<UInt32>, rounds: Int, nextKey: (Int, UnsafeBufferPointer<UInt8>) -> SIMD4<UInt32>
    ) -> SIMD4<UInt32> {
        sbox.withUnsafeBufferPointer { sbox in
            columns.withUnsafeBufferPointer { columns in
                @inline(__always)
                func mix(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32) -> UInt32 {
                    func rotated(_ word: UInt32, _ count: UInt32) -> UInt32 { word &>> count | word &<< (32 - count) }
                    let first = columns[Int(a >> 24)] ^ rotated(columns[Int(b >> 16 & 0xFF)], 8)
                    return first ^ rotated(columns[Int(c >> 8 & 0xFF)], 16) ^ rotated(columns[Int(d & 0xFF)], 24)
                }
                var s = state
                for round in 1..<rounds {
                    let (a, b, c, d) = (s[0], s[1], s[2], s[3])
                    s = SIMD4(mix(a, b, c, d), mix(b, c, d, a), mix(c, d, a, b), mix(d, a, b, c)) ^ nextKey(round, sbox)
                }
                // The last round leaves out MixColumns.
                let (a, b, c, d) = (s[0], s[1], s[2], s[3])
                s[0] = substitute(sbox, a, b, c, d)
                s[1] = substitute(sbox, b, c, d, a)
                s[2] = substitute(sbox, c, d, a, b)
                s[3] = substitute(sbox, d, a, b, c)
                return s ^ nextKey(rounds, sbox)
            }
        }
    }

    static func encrypt(_ block: SIMD16<UInt8>, key: SIMD16<UInt8>) -> SIMD16<UInt8> {
        var k = SIMD4<UInt32>(bigEndianBytes: key)
        var roundConstant: UInt32 = 1
        return encrypt(SIMD4(bigEndianBytes: block) ^ k, rounds: 10) { _, sbox in
            // The next round key (§5.2).
            let last = k[3] << 8 | k[3] >> 24
            k[0] ^= substitute(sbox, last, last, last, last) ^ roundConstant << 24
            k[1] ^= k[0]
            k[2] ^= k[1]
            k[3] ^= k[2]
            roundConstant = (roundConstant << 1) ^ (roundConstant & 0x80 != 0 ? 0x11B : 0)
            return k
        }.bigEndianBytes
    }
}

extension SIMD4<UInt32> {
    init(bigEndianBytes bytes: SIMD16<UInt8>) {
        let words = unsafeBitCast(bytes, to: SIMD4<UInt32>.self)
        self.init(words[0].bigEndian, words[1].bigEndian, words[2].bigEndian, words[3].bigEndian)
    }

    var bigEndianBytes: SIMD16<UInt8> {
        unsafeBitCast(
            SIMD4(self[0].bigEndian, self[1].bigEndian, self[2].bigEndian, self[3].bigEndian), to: SIMD16<UInt8>.self)
    }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension QUIC: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
