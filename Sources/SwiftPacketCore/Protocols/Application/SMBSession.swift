import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Follows one SMB 2 or 3 connection, opens encrypted messages and checks signatures.
///
/// Both need the session key, which the login gives to the two sides. Without it the connection
/// still shows what each message uses.
public struct SMB2Connection: Sendable {
    public enum SigningAlgorithm: UInt16, Sendable, Hashable { case hmacSHA256, aesCMAC, aesGMAC }
    public enum Cipher: UInt16, Sendable, Hashable { case aes128CCM = 1, aes128GCM, aes256CCM, aes256GCM }

    public enum Protection: Sendable, Equatable {
        case none
        /// The signature matches, does not match, or has no known key.
        case signed(SigningAlgorithm, isValid: Bool?)
        case encrypted(Cipher)
    }
    public struct Received: Sendable, Equatable {
        public let message: SMB2Message
        public let protection: Protection
    }
    /// What one packet holds.
    public enum Packet: Sendable, Equatable {
        case messages([Received])
        /// Encrypted, without the right key.
        case sealed(sessionID: UInt64)
        case oldNegotiate(SMB1Negotiate)
    }

    private struct Keys: Sendable {
        let signing, client, server: Data
    }
    private let sessionKeys: [UInt64: Data]
    private var keys: [UInt64: Keys] = [:]
    /// The digests of SMB 3.1.1 over all messages before a login is complete.
    private var negotiated = Data(count: 64)
    private var logins: [UInt64: Data] = [:]
    /// The digests that include a login request, by its message number.
    private var requests: [UInt64: Data] = [:]

    /// The dialect that the server chose, such as `0x0311`.
    public private(set) var dialect: UInt16?
    public private(set) var cipher: Cipher?
    public private(set) var signing: SigningAlgorithm?

    /// `sessionKeys` has the key of each session number.
    public init(sessionKeys: [UInt64: Data] = [:]) { self.sessionKeys = sessionKeys }

    /// Takes the next packet, with or without the four bytes of its length. `nil` if it is not SMB.
    public mutating func receive(_ packet: Data, fromServer: Bool) -> Packet? {
        let data = packet.first == 0 ? packet.dropFirst(4) : packet
        if let old = SMB1Negotiate.parse(data) { return .oldNegotiate(old) }
        if data.starts(with: [0xFD, 0x53, 0x4D, 0x42]) {
            guard data.count > 52 else { return nil }
            let session = Self.number(data, 44)
            guard let cipher, let opened = open(data, cipher, session, fromServer) else { return .sealed(sessionID: session) }
            let messages = split(opened, fromServer, cipher)
            return messages.isEmpty ? nil : .messages(messages)
        }
        let messages = split(data, fromServer, nil)
        return messages.isEmpty ? nil : .messages(messages)
    }

    private static func number(_ data: Data, _ place: Int) -> UInt64 {
        data.dropFirst(place).prefix(8).reversed().reduce(0) { $0 << 8 | UInt64($1) }
    }

    private mutating func split(_ data: Data, _ fromServer: Bool, _ cipher: Cipher?) -> [Received] {
        var result = [Received]()
        var session: UInt64 = 0
        for message in SMB2Message.parseAll(data) {
            // A related request may leave out the session.
            if message.sessionID != .max { session = message.sessionID }
            // The answer to a login already has a signature with the new key.
            follow(message)
            result.append(
                Received(message: message, protection: cipher.map(Protection.encrypted) ?? protection(message, session, fromServer)))
        }
        return result
    }

    // MARK: Start

    private mutating func follow(_ message: SMB2Message) {
        guard message.command == .negotiate || message.command == .sessionSetup else { return }
        func digest(_ start: Data) -> Data { Data(SHA512.hash(data: start + message.bytes)) }
        switch (message.command, message.contents) {
        case (.negotiate, .negotiate): negotiated = digest(Data(count: 64))
        case (.negotiate, .negotiateReply(let reply)):
            // This number only asks a client to negotiate again.
            guard reply.dialect != 0x02FF else { return }
            negotiated = digest(negotiated)
            dialect = reply.dialect
            signing = reply.dialect < 0x0300 ? .hmacSHA256 : .aesCMAC
            // The first versions with encryption have no choice.
            cipher = reply.dialect == 0x0300 || reply.dialect == 0x0302 ? .aes128CCM : nil
            for context in reply.contexts {
                if case .signing(let list) = context, let first = list.first { signing = SigningAlgorithm(rawValue: first) }
                if case .encryption(let list) = context, let first = list.first { cipher = Cipher(rawValue: first) }
            }
        case (.sessionSetup, .sessionSetup):
            // Each request has its answer before the next one, but a client may never get one.
            if requests.count > 64 { requests.removeAll() }
            requests[message.messageID] = digest(logins[message.sessionID] ?? negotiated)
        case (.sessionSetup, .sessionSetupReply):
            guard let before = requests.removeValue(forKey: message.messageID) else { return }
            if message.status == 0 {
                logins[message.sessionID] = nil
                if keys[message.sessionID] == nil, let key = sessionKeys[message.sessionID] {
                    keys[message.sessionID] = derive(key, before)
                }
            } else {
                if logins.count > 4096 { logins.removeAll() }
                logins[message.sessionID] = digest(before)
            }
        default: break
        }
    }

    /// The key derivation of NIST SP 800-108 in counter mode, with the labels of MS-SMB2 §3.1.4.2.
    private func derive(_ key: Data, _ digest: Data) -> Keys {
        guard let dialect, dialect >= 0x0300 else { return Keys(signing: key, client: Data(), server: Data()) }
        let isNew = dialect >= 0x0311
        func make(_ label: String, _ context: String, _ size: Int) -> Data {
            var input = Data([0, 0, 0, 1])
            input += Data(label.utf8) + [0, 0]
            input += isNew ? digest : Data(context.utf8) + [0]
            input += [0, 0, UInt8(size / 32), UInt8(size * 8 & 0xFF)]
            let secret = SymmetricKey(data: size == 32 ? key : key.prefix(16))
            return Data(HMAC<SHA256>.authenticationCode(for: input, using: secret).prefix(size))
        }
        let size = cipher == .aes256CCM || cipher == .aes256GCM ? 32 : 16
        return Keys(
            signing: make(isNew ? "SMBSigningKey" : "SMB2AESCMAC", "SmbSign", 16),
            client: make(isNew ? "SMBC2SCipherKey" : "SMB2AESCCM", "ServerIn ", size),
            server: make(isNew ? "SMBS2CCipherKey" : "SMB2AESCCM", "ServerOut", size))
    }

    // MARK: Protection

    private func protection(_ message: SMB2Message, _ session: UInt64, _ fromServer: Bool) -> Protection {
        guard message.isSigned, let signing else { return .none }
        guard let key = keys[session]?.signing else { return .signed(signing, isValid: nil) }
        let plain = message.bytes.prefix(48) + Data(count: 16) + message.bytes.dropFirst(64)
        let code: Data
        switch signing {
        case .hmacSHA256: code = Data(HMAC<SHA256>.authenticationCode(for: plain, using: SymmetricKey(data: key)).prefix(16))
        case .aesCMAC: code = Data(AESBlockCipher(key)?.authenticationCode(plain) ?? [])
        case .aesGMAC:
            var nonce = Data((0..<8).map { UInt8(truncatingIfNeeded: message.messageID >> ($0 * 8)) })
            nonce += [(fromServer ? 1 : 0) | (message.command == .cancel ? 2 : 0), 0, 0, 0]
            guard let place = try? AES.GCM.Nonce(data: nonce),
                let box = try? AES.GCM.seal(Data(), using: SymmetricKey(data: key), nonce: place, authenticating: plain)
            else { return .signed(signing, isValid: nil) }
            code = box.tag
        }
        return .signed(signing, isValid: code == message.signature)
    }

    private func open(_ data: Data, _ cipher: Cipher, _ session: UInt64, _ fromServer: Bool) -> Data? {
        guard let keys = keys[session] else { return nil }
        let key = fromServer ? keys.server : keys.client
        let start = data.startIndex
        let tag = data[(start + 4)..<(start + 20)]
        let isCCM = cipher == .aes128CCM || cipher == .aes256CCM
        let nonce = data[(start + 20)..<(start + 20 + (isCCM ? 11 : 12))]
        let header = data[(start + 20)..<(start + 52)]
        let text = data[(start + 52)...]
        if isCCM { return AESBlockCipher(key)?.openCCM(text, tag: tag, nonce: nonce, authenticating: header).map { Data($0) } }
        guard let place = try? AES.GCM.Nonce(data: nonce),
            let box = try? AES.GCM.SealedBox(nonce: place, ciphertext: text, tag: tag)
        else { return nil }
        return try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: header)
    }
}
