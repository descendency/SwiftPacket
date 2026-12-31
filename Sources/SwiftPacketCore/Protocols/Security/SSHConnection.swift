import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Secrets of SSH key exchanges, in the format that Wireshark reads: the cookie of the client's
/// KEXINIT, the word `SHARED_SECRET`, and the secret, with hexadecimal digits.
public struct SSHKeyLog: Sendable {
    private var secrets: [Data: Data] = [:]

    public init() {}

    public static func parse(_ text: String) -> SSHKeyLog {
        func bytes(_ digits: Substring) -> Data? {
            let digits = Array(digits.utf8)
            guard digits.count % 2 == 0 else { return nil }
            let values = digits.map { Character(UnicodeScalar($0)).hexDigitValue }
            guard !values.contains(nil) else { return nil }
            return Data(stride(from: 0, to: values.count, by: 2).map { UInt8(values[$0]! << 4 | values[$0 + 1]!) })
        }
        var log = SSHKeyLog()
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: " ")
            guard parts.count == 3, parts[1] == "SHARED_SECRET", let cookie = bytes(parts[0]), cookie.count == 16,
                let secret = bytes(parts[2])
            else { continue }
            log.secrets[cookie] = secret
        }
        return log
    }

    public func secret(forCookie cookie: Data) -> Data? { secrets[cookie] }
}

/// What both sides of an SSH connection agree on. The first name of the client that the server also
/// has wins.
public struct SSHAlgorithms: Sendable, Equatable {
    public let keyExchange: String
    public let hostKey: String
    /// These have the client's direction first.
    public let ciphers: [String]
    /// Empty for ciphers that authenticate by themselves.
    public let macs: [String]
    public let compressions: [String]

    public init?(client: SSHKEXInit, server: SSHKEXInit) {
        func first(_ offer: [String], _ answer: [String]) -> String? { offer.first { answer.contains($0) } }
        func isMarker(_ name: String) -> Bool { name.hasPrefix("ext-info-") || name.hasPrefix("kex-strict-") }
        guard let keyExchange = first(client.kexAlgorithms.filter { !isMarker($0) }, server.kexAlgorithms),
            let hostKey = first(client.serverHostKeyAlgorithms, server.serverHostKeyAlgorithms),
            let up = first(client.encryptionAlgorithmsClientToServer, server.encryptionAlgorithmsClientToServer),
            let down = first(client.encryptionAlgorithmsServerToClient, server.encryptionAlgorithmsServerToClient),
            let compressionUp = first(
                client.compressionAlgorithmsClientToServer, server.compressionAlgorithmsClientToServer),
            let compressionDown = first(
                client.compressionAlgorithmsServerToClient, server.compressionAlgorithmsServerToClient)
        else { return nil }
        func mac(_ cipher: String, _ offer: [String], _ answer: [String]) -> String? {
            cipher.contains("gcm") || cipher.contains("poly1305") ? "" : first(offer, answer)
        }
        guard let macUp = mac(up, client.macAlgorithmsClientToServer, server.macAlgorithmsClientToServer),
            let macDown = mac(down, client.macAlgorithmsServerToClient, server.macAlgorithmsServerToClient)
        else { return nil }
        (self.keyExchange, self.hostKey, ciphers) = (keyExchange, hostKey, [up, down])
        (macs, compressions) = ([macUp, macDown], [compressionUp, compressionDown])
    }
}

/// One packet of an SSH connection.
public struct SSHPacket: Sendable {
    public let fromServer: Bool
    /// The number of the packet in its direction.
    public let sequence: UInt32
    /// Whether the packet was encrypted.
    public let isEncrypted: Bool
    /// The message without padding.
    public let payload: Data
    /// Nil if the message breaks its format.
    public let message: SSHMessage?
}

/// Follows an SSH connection and opens its packets with the secrets of a key log.
///
/// Give it the bytes of each side in the order in which they arrived. Without a secret, the packets
/// up to the key exchange still come out. AES in the GCM, CTR and CBC modes and
/// `chacha20-poly1305@openssh.com` are here. The codes of UMAC are not checked, and compressed
/// packets are not expanded.
public struct SSHConnection: Sendable {
    public private(set) var clientIdentification: SSHIdentification?
    public private(set) var serverIdentification: SSHIdentification?
    /// Lines that the server sent before its version.
    public private(set) var greeting: [String] = []
    /// The result of the last negotiation.
    public private(set) var algorithms: SSHAlgorithms?
    /// The key of the server from the last exchange.
    public private(set) var hostKey: SSHKEXDHReply?
    /// How many key exchanges both sides have completed.
    public private(set) var keyExchangeCount = 0
    /// Whether both sides reset their packet numbers, against the Terrapin attack.
    public private(set) var isStrict = false
    /// Whether the client sent its first share before it knew the choice, and whether that was right.
    public private(set) var isGuessRight: Bool?

    /// Whether packets of one side can no longer be read, usually for lack of a secret.
    public func isSealed(fromServer: Bool) -> Bool { sides[fromServer ? 1 : 0].isSealed }

    private struct Side: Sendable {
        var buffer = Data()
        var hasVersion = false
        var sequence: UInt32 = 0
        var opener: Opener?
        var isSealed = false
    }
    private struct Exchange: Sendable {
        var offers: [SSHKEXInit?] = [nil, nil]
        var payloads = [Data(), Data()]
        /// Whether the next share of the client is a wrong guess.
        var skipsShare = false
        var group = Data()
        var clientShare: Data?
        var serverShare: Data?
        var hostKey: Data?
        var hash: [UInt8]?
        var keysSent = 0
    }
    private let keyLog: SSHKeyLog
    private var sides = [Side(), Side()]
    private var exchange = Exchange()
    private var sessionID: [UInt8] = []
    private var authMethod: SSHAuthMethod?
    private static let maximumPacketLength = 1 << 18

    public init(keyLog: SSHKeyLog = SSHKeyLog()) { self.keyLog = keyLog }

    /// Adds bytes of one side and returns the packets that they complete.
    public mutating func receive(_ bytes: Data, fromServer: Bool) -> [SSHPacket] {
        let side = fromServer ? 1 : 0
        guard !sides[side].isSealed else { return [] }
        sides[side].buffer.append(bytes)
        if !sides[side].hasVersion {
            guard let version = SSHIdentification.parse(sides[side].buffer) else {
                if sides[side].buffer.count > SSHIdentification.bannerWindow { seal(side) }
                return []
            }
            if fromServer {
                serverIdentification = version
                let lines = String(decoding: sides[side].buffer.prefix(version.bytesConsumed), as: UTF8.self)
                greeting = lines.split(whereSeparator: \.isNewline).dropLast().map(String.init)
            } else {
                clientIdentification = version
            }
            sides[side].hasVersion = true
            sides[side].buffer.removeFirst(version.bytesConsumed)
        }
        var packets = [SSHPacket]()
        while !sides[side].isSealed, let payload = next(side) {
            let message = try? SSHMessage.parse(payload, method: authMethod)
            packets.append(
                SSHPacket(
                    fromServer: fromServer, sequence: sides[side].sequence, isEncrypted: sides[side].opener != nil,
                    payload: payload, message: message))
            sides[side].sequence &+= 1
            if let message { follow(message, payload, side) }
        }
        // A slice would keep all earlier bytes alive.
        sides[side].buffer = Data(sides[side].buffer)
        return packets
    }

    private mutating func seal(_ side: Int) {
        sides[side].isSealed = true
        sides[side].buffer = Data()
    }

    private mutating func next(_ side: Int) -> Data? {
        let result: SSHBinaryPacketResult
        if sides[side].opener != nil {
            result = sides[side].opener!.open(
                sides[side].buffer, sequence: sides[side].sequence, maximumLength: Self.maximumPacketLength)
        } else {
            result = SSHBinaryPacketFramer.parse(sides[side].buffer, maximumPacketLength: Self.maximumPacketLength)
        }
        switch result {
        case .incomplete: return nil
        case .malformed:
            seal(side)
            return nil
        case .packet(let payload, let count):
            sides[side].buffer = sides[side].buffer.dropFirst(count)
            return payload
        }
    }

    // MARK: Key exchange

    private mutating func follow(_ message: SSHMessage, _ payload: Data, _ side: Int) {
        switch message {
        case .keyExchangeInit(let offer):
            if exchange.offers[side] != nil { exchange = Exchange() }
            exchange.offers[side] = offer
            exchange.payloads[side] = payload
            if let client = exchange.offers[0], let server = exchange.offers[1] { agree(client, server) }
        case .keyExchange(let type, let body): share(type, body, side)
        case .newKeys: changeKeys(side)
        case .authRequest(_, _, let method): authMethod = method
        case .authSuccess:
            // The delayed method of OpenSSH begins here.
            for side in 0..<2 where algorithms?.compressions[side] == "zlib@openssh.com" { seal(side) }
        default: break
        }
    }

    private mutating func agree(_ client: SSHKEXInit, _ server: SSHKEXInit) {
        algorithms = SSHAlgorithms(client: client, server: server)
        if keyExchangeCount == 0 {
            isStrict = client.kexAlgorithms.contains("kex-strict-c-v00@openssh.com")
                && server.kexAlgorithms.contains("kex-strict-s-v00@openssh.com")
        }
        // The flag comes before four reserved bytes.
        guard exchange.payloads[0].dropLast(4).last == 1 else { return }
        let isRight = client.kexAlgorithms.first == server.kexAlgorithms.first
            && client.serverHostKeyAlgorithms.first == server.serverHostKeyAlgorithms.first
        isGuessRight = isRight
        if isRight { return }
        if exchange.clientShare != nil { exchange.clientShare = nil } else { exchange.skipsShare = true }
    }

    private mutating func share(_ type: UInt8, _ body: Data, _ side: Int) {
        let isNegotiated = algorithms?.keyExchange.contains("group-exchange") == true
        if side == 0 {
            if exchange.skipsShare {
                exchange.skipsShare = false
            } else if isNegotiated, type != 32 {
                exchange.group = body
            } else {
                exchange.clientShare = body
            }
        } else if isNegotiated, type == 31 {
            exchange.group += body
        } else {
            var reader = ByteReader(body)
            guard let key = try? reader.readVector32(), let start = Optional(reader.remaining),
                (try? reader.readVector32()) != nil
            else { return }
            exchange.hostKey = key
            exchange.serverShare = Data(body.suffix(start).prefix(start - reader.remaining))
            hostKey = SSHKEXDHReply.parsePayload(Data([SSHMessageCode.kexDHReply]) + body)
        }
    }

    private mutating func changeKeys(_ side: Int) {
        exchange.keysSent += 1
        if exchange.keysSent == 2 { keyExchangeCount += 1 }
        if isStrict { sides[side].sequence = 0 }
        guard let algorithms, let opener = makeOpener(algorithms, side) else { return seal(side) }
        sides[side].opener = opener
        if algorithms.compressions[side] == "zlib" { seal(side) }
    }

    private mutating func makeOpener(_ algorithms: SSHAlgorithms, _ side: Int) -> Opener? {
        guard let cookie = exchange.offers[0]?.cookie, let shared = keyLog.secret(forCookie: cookie),
            let digest = Self.digest(algorithms.keyExchange), let client = clientIdentification,
            let server = serverIdentification, let clientShare = exchange.clientShare,
            let serverShare = exchange.serverShare, let hostKey = exchange.hostKey
        else { return nil }
        func vector(_ bytes: Data) -> Data {
            Data((0..<4).map { UInt8(truncatingIfNeeded: bytes.count >> (24 - 8 * $0)) }) + bytes
        }
        let secret = vector(shared)
        if exchange.hash == nil {
            var input = vector(Data(client.raw.utf8)) + vector(Data(server.raw.utf8))
            for payload in exchange.payloads { input += vector(payload) }
            input += vector(hostKey) + exchange.group + clientShare + serverShare + secret
            exchange.hash = digest(input)
        }
        let hash = exchange.hash!
        if sessionID.isEmpty { sessionID = hash }
        func derive(_ letter: UInt8, _ count: Int) -> Data {
            // The letters go up by one from the client to the server.
            var result = digest(secret + hash + [letter + UInt8(side)] + sessionID)
            while result.count < count { result += digest(secret + hash + result) }
            return Data(result.prefix(count))
        }
        return Opener(cipher: algorithms.ciphers[side], mac: algorithms.macs[side], derive)
    }

    private static func digest(_ method: String) -> ((Data) -> [UInt8])? {
        let name = method.prefix { $0 != "@" }
        if name.hasSuffix("sha512") || name.hasSuffix("nistp521") { return { Array(SHA512.hash(data: $0)) } }
        if name.hasSuffix("sha384") || name.hasSuffix("nistp384") { return { Array(SHA384.hash(data: $0)) } }
        if name.hasSuffix("sha256") || name.hasSuffix("nistp256") { return { Array(SHA256.hash(data: $0)) } }
        if name.hasSuffix("sha1") { return { Array(Insecure.SHA1.hash(data: $0)) } }
        return nil
    }

    // MARK: Packets

    /// The state of the cipher in one direction.
    private struct Opener: Sendable {
        private enum Cipher {
            case gcm(TLS13AEAD, key: Data, fixed: [UInt8], counter: UInt64)
            case chacha(main: Data, header: Data)
            case ctr(AESBlockCipher, counter: [UInt8])
            case cbc(AESBlockCipher, last: [UInt8])
        }
        private struct Code {
            enum Hash { case md5, sha1, sha256, sha512, unknown }
            let hash: Hash
            let length: Int
            /// Whether the code covers the encrypted packet, whose length is then in the clear.
            let isOuter: Bool
            let key: Data

            init?(_ name: String, _ derive: (UInt8, Int) -> Data) {
                isOuter = name.contains("-etm@")
                let size: Int
                switch name.prefix(while: { $0 != "@" }).replacingOccurrences(of: "-etm", with: "") {
                case "hmac-sha2-256": (hash, size, length) = (.sha256, 32, 32)
                case "hmac-sha2-512": (hash, size, length) = (.sha512, 64, 64)
                case "hmac-sha1": (hash, size, length) = (.sha1, 20, 20)
                case "hmac-sha1-96": (hash, size, length) = (.sha1, 20, 12)
                case "hmac-md5": (hash, size, length) = (.md5, 16, 16)
                case "umac-64": (hash, size, length) = (.unknown, 16, 8)
                case "umac-128": (hash, size, length) = (.unknown, 16, 16)
                default: return nil
                }
                key = derive(69, size)
            }

            func matches(_ code: Data, _ sequence: UInt32, _ bytes: Data) -> Bool {
                let input = Data((0..<4).map { UInt8(truncatingIfNeeded: sequence >> UInt32(24 - 8 * $0)) }) + bytes
                let key = SymmetricKey(data: key)
                let found: [UInt8]
                switch hash {
                case .md5: found = Array(HMAC<Insecure.MD5>.authenticationCode(for: input, using: key))
                case .sha1: found = Array(HMAC<Insecure.SHA1>.authenticationCode(for: input, using: key))
                case .sha256: found = Array(HMAC<SHA256>.authenticationCode(for: input, using: key))
                case .sha512: found = Array(HMAC<SHA512>.authenticationCode(for: input, using: key))
                case .unknown: return true
                }
                return found.prefix(length).elementsEqual(code)
            }
        }
        private var cipher: Cipher
        private let code: Code?

        /// The letters are those of RFC 4253 section 7.2 for the client: A for the IV, C for the key
        /// and E for the code.
        init?(cipher name: String, mac: String, _ derive: (UInt8, Int) -> Data) {
            switch name {
            case "aes128-gcm@openssh.com", "aes256-gcm@openssh.com":
                let aead: TLS13AEAD = name.hasPrefix("aes128") ? .aes128GCM : .aes256GCM
                let iv = Array(derive(65, 12))
                cipher = .gcm(
                    aead, key: derive(67, aead.keyLength), fixed: Array(iv[..<4]),
                    counter: iv[4...].reduce(0) { $0 << 8 | UInt64($1) })
                code = nil
            case "chacha20-poly1305@openssh.com":
                let key = derive(67, 64)
                cipher = .chacha(main: key.prefix(32), header: Data(key.suffix(32)))
                code = nil
            default:
                let parts = name.split(separator: "-")
                guard parts.count == 2, let size = ["aes128": 16, "aes192": 24, "aes256": 32][parts[0]],
                    let block = AESBlockCipher(derive(67, size)), let code = Code(mac, derive)
                else { return nil }
                let iv = Array(derive(65, 16))
                switch parts[1] {
                case "ctr": cipher = .ctr(block, counter: iv)
                case "cbc": cipher = .cbc(block, last: iv)
                default: return nil
                }
                self.code = code
            }
        }

        private static func length(_ bytes: some Collection<UInt8>) -> Int { bytes.prefix(4).reduce(0) { $0 << 8 | Int($1) } }

        /// Takes the padding away from an opened packet without its length.
        private static func finish(_ body: some Collection<UInt8>, _ consumed: Int) -> SSHBinaryPacketResult {
            guard let padding = body.first, padding >= 4, body.count > Int(padding) + 1 else { return .malformed }
            return .packet(payload: Data(body.dropFirst().dropLast(Int(padding))), consumed: consumed)
        }

        mutating func open(_ bytes: Data, sequence: UInt32, maximumLength: Int) -> SSHBinaryPacketResult {
            guard bytes.count >= 4 else { return .incomplete }
            switch cipher {
            case .gcm(let aead, let key, let fixed, let counter):
                let size = Self.length(bytes)
                guard 2...maximumLength ~= size else { return .malformed }
                guard bytes.count >= size + 20 else { return .incomplete }
                let nonce = fixed + (0..<8).map { UInt8(truncatingIfNeeded: counter >> UInt64(56 - 8 * $0)) }
                let text = bytes.dropFirst(4).prefix(size)
                let tag = bytes.dropFirst(4 + size).prefix(16)
                guard let plain = aead.open(text, tag: tag, key: key, nonce: nonce, authenticating: bytes.prefix(4)) else {
                    return .malformed
                }
                cipher = .gcm(aead, key: key, fixed: fixed, counter: counter &+ 1)
                return Self.finish(plain, size + 20)
            case .chacha(let main, let header):
                let nonce = [0, 0, 0, 0] + (0..<4).map { UInt8(truncatingIfNeeded: sequence >> UInt32(24 - 8 * $0)) }
                let size = Self.length(ChaCha20.apply(bytes.prefix(4), key: header, counter: 0, nonce: nonce))
                guard 2...maximumLength ~= size else { return .malformed }
                guard bytes.count >= size + 20 else { return .incomplete }
                let tagKey = Array(ChaCha20.apply(Data(count: 32), key: main, counter: 0, nonce: nonce))
                let sealed = bytes.prefix(4 + size)
                guard Poly1305.tag(sealed, key: tagKey).elementsEqual(bytes.dropFirst(4 + size).prefix(16)) else {
                    return .malformed
                }
                return Self.finish(ChaCha20.apply(sealed.dropFirst(4), key: main, counter: 1, nonce: nonce), size + 20)
            case .ctr(let block, let counter):
                return open(bytes, sequence, maximumLength) { sealed in
                    let result = block.applyCTR(sealed, counter: counter)
                    return (result.bytes, .ctr(block, counter: result.next))
                }
            case .cbc(let block, let last):
                return open(bytes, sequence, maximumLength) { sealed in
                    block.decryptCBC(sealed, initial: last).map { ($0, .cbc(block, last: Array(sealed.suffix(16)))) }
                }
            }
        }

        /// The packets of the block modes, where a separate code follows.
        private mutating func open(
            _ bytes: Data, _ sequence: UInt32, _ maximumLength: Int, _ decrypt: (Data) -> ([UInt8], Cipher)?
        ) -> SSHBinaryPacketResult {
            guard let code else { return .malformed }
            let size: Int
            if code.isOuter {
                size = Self.length(bytes)
            } else {
                guard bytes.count >= 16 else { return .incomplete }
                guard let first = decrypt(bytes.prefix(16)) else { return .malformed }
                size = Self.length(first.0)
            }
            let clear = code.isOuter ? 4 : 0
            guard 2...maximumLength ~= size, (size + 4 - clear) % 16 == 0 else { return .malformed }
            guard bytes.count >= 4 + size + code.length else { return .incomplete }
            let sealed = bytes.dropFirst(clear).prefix(4 + size - clear)
            guard let (plain, next) = decrypt(sealed) else { return .malformed }
            let covered = code.isOuter ? bytes.prefix(4 + size) : Data(plain)
            guard code.matches(bytes.dropFirst(4 + size).prefix(code.length), sequence, covered) else { return .malformed }
            cipher = next
            return Self.finish(plain.dropFirst(4 - clear), 4 + size + code.length)
        }
    }
}
