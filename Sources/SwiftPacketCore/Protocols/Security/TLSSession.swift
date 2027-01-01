import Foundation

/// Decrypts the records of one TLS connection, in order, with secrets from a key log.
///
/// It follows the handshake to choose the secret, the cipher suite and the sequence number of each
/// record. It supports the suites of ``TLS13TrafficKeys`` and, from SSL 3.0 to TLS 1.2,
/// of ``TLSRecordDecryptor``.
public struct TLSSessionDecryptor: Sendable {
    /// The content of one record.
    public struct Content: Sendable, Equatable {
        /// The type inside the encryption, such as 22 for handshake and 23 for application data.
        public let contentType: UInt8
        public let bytes: Data
        public let wasEncrypted: Bool
        /// Zero bytes that hide the real length (RFC 8446 §5.4).
        public var paddingLength = 0
    }

    private enum Keys: Sendable {
        case modern(secret: Data, TLS13TrafficKeys)
        case older(TLSRecordDecryptor)
    }
    private struct Side: Sendable {
        var keys: Keys?
        /// The side has announced that its records are encrypted from now on.
        var isSealed = false
        var sequence: UInt64 = 0
        /// Keys of later stages of the handshake.
        var next: [Keys] = []
        var handshake = Data()
    }

    private let keyLog: SSLKeyLog
    private var client = Side()
    private var server = Side()
    private var clientRandom: Data?
    private var serverRandom: Data?
    private var cipherSuite: UInt16 = 0
    private var encryptsFirst = false
    /// The version that the server chose.
    public private(set) var version: UInt16?

    public init(keyLog: SSLKeyLog) { self.keyLog = keyLog }

    /// The content of the next record of a side, or `nil` if there is no key that opens it.
    public mutating func receive(_ record: TLSRecord, fromServer: Bool) -> Content? {
        var side = fromServer ? server : client
        let content: Content?
        if record.isChangeCipherSpec {
            // Version 1.3 sends this only to look like older versions.
            if let version, version != 0x0304 {
                side.keys = olderKeys(fromServer: fromServer)
                side.sequence = 0
                side.isSealed = true
            }
            content = Content(contentType: 20, bytes: record.fragment, wasEncrypted: false)
        } else if side.keys == nil, side.isSealed || (version == 0x0304 && record.isApplicationData) {
            content = nil
        } else if side.keys == nil || (isModern && !record.isApplicationData) {
            content = Content(contentType: record.contentType, bytes: record.fragment, wasEncrypted: false)
        } else {
            content = Self.open(record, &side, fromServer: fromServer)
        }
        if fromServer { server = side } else { client = side }
        if let content, content.contentType == 22 { read(content.bytes, fromServer: fromServer) }
        return content
    }

    private var isModern: Bool { version == 0x0304 || version == nil }

    private static func open(_ record: TLSRecord, _ side: inout Side, fromServer: Bool) -> Content? {
        guard let keys = side.keys else { return nil }
        if case .older(var decryptor) = keys {
            // Old ciphers change with every record.
            side.keys = nil
            let plain = decryptor.decrypt(record)
            side.keys = .older(decryptor)
            return plain.map { Content(contentType: record.contentType, bytes: $0, wasEncrypted: true) }
        }
        if let content = open(record, keys, side.sequence, fromServer: fromServer) {
            side.sequence += 1
            return content
        }
        // The previous stage ends early if the server refuses early data.
        for (index, keys) in side.next.enumerated() {
            guard let content = open(record, keys, 0, fromServer: fromServer) else { continue }
            side.keys = keys
            side.sequence = 1
            side.next.removeFirst(index + 1)
            return content
        }
        return nil
    }
    private static func open(_ record: TLSRecord, _ keys: Keys, _ sequence: UInt64, fromServer: Bool) -> Content? {
        switch keys {
        case .modern(_, let keys):
            keys.decryptRecord(record, sequenceNumber: sequence)
                .map {
                    Content(
                        contentType: $0.contentType, bytes: $0.plaintext, wasEncrypted: true,
                        paddingLength: record.fragment.count - keys.aead.tagLength - 1 - $0.plaintext.count)
                }
        case .older: nil
        }
    }

    private func olderKeys(fromServer: Bool) -> Keys? {
        guard let clientRandom, let serverRandom, let version,
            let secret = keyLog.secret(forClientRandom: clientRandom, label: .clientRandom)
        else { return nil }
        return TLSRecordDecryptor(
            masterSecret: secret, clientRandom: clientRandom, serverRandom: serverRandom, cipherSuite: cipherSuite,
            version: version, isClient: !fromServer, encryptThenMAC: encryptsFirst
        ).map(Keys.older)
    }
    private func keys(_ label: SSLKeyLogLabel, _ suite: UInt16) -> Keys? {
        guard let clientRandom, let secret = keyLog.secret(forClientRandom: clientRandom, label: label) else { return nil }
        return TLS13TrafficKeys(trafficSecret: secret, cipherSuite: suite).map { .modern(secret: secret, $0) }
    }

    /// Follows the handshake messages of one side.
    private mutating func read(_ bytes: Data, fromServer: Bool) {
        var rest = (fromServer ? server : client).handshake + bytes
        while rest.count >= 4 {
            let head = Array(rest.prefix(4))
            let count = 4 + (Int(head[1]) << 16 | Int(head[2]) << 8 | Int(head[3]))
            guard rest.count >= count else { break }
            message(head[0], Data(rest.dropFirst(4).prefix(count - 4)), fromServer: fromServer)
            rest = Data(rest.dropFirst(count))
        }
        if fromServer { server.handshake = rest } else { client.handshake = rest }
    }

    private mutating func message(_ type: UInt8, _ body: Data, fromServer: Bool) {
        switch type {
        case 1:
            guard !fromServer, let hello = TLSClientHello.parse(body) else { return }
            clientRandom = hello.random
            // Early data starts before the server has chosen a suite.
            if hello.extensionTypes.contains(42), version == nil,
                let secret = keyLog.secret(forClientRandom: hello.random, label: .clientEarlyTrafficSecret) {
                let suite = hello.cipherSuites.first {
                    TLS13AEAD(cipherSuite: $0).map { ($0.usesSHA384 ? 48 : 32) == secret.count } == true
                }
                if let suite { client.keys = keys(.clientEarlyTrafficSecret, suite) }
            }
        case 2:
            guard fromServer, let hello = TLSServerHello.parse(body), !hello.isHelloRetryRequest else { return }
            serverRandom = hello.random
            cipherSuite = hello.cipherSuite
            version = hello.negotiatedVersion
            encryptsFirst = hello.extensionTypes.contains(22)
            guard version == 0x0304 else { return }
            server.next = [keys(.serverTrafficSecret0, cipherSuite)].compactMap { $0 }
            server.keys = keys(.serverHandshakeTrafficSecret, cipherSuite)
            server.sequence = 0
            client.next = [keys(.clientTrafficSecret0, cipherSuite)].compactMap { $0 }
            let own = keys(.clientHandshakeTrafficSecret, cipherSuite)
            if client.keys == nil {
                client.keys = own
            } else if let own {
                client.next.insert(own, at: 0)
            }
        case 5, 20:
            // The end of early data, or of the handshake, brings the keys of the next stage.
            guard version == 0x0304 else { return }
            if fromServer { Self.advance(&server) } else { Self.advance(&client) }
        case 24:
            if fromServer { Self.update(&server) } else { Self.update(&client) }
        default: break
        }
    }
    private static func advance(_ side: inout Side) {
        guard !side.next.isEmpty else { return }
        side.keys = side.next.removeFirst()
        side.sequence = 0
    }
    private static func update(_ side: inout Side) {
        guard case .modern(let secret, let keys)? = side.keys else { return }
        let new = TLS13TrafficKeys.hkdfExpandLabel(
            prk: secret, label: "traffic upd", length: secret.count, useSHA384: keys.aead.usesSHA384)
        side.keys = TLS13TrafficKeys(trafficSecret: new, aead: keys.aead).map { .modern(secret: new, $0) }
        side.sequence = 0
    }
}

extension TLSRecord {
    /// The whole record at the start of `data`, or `nil` if it is incomplete or is not a record.
    public static func parse(_ data: Data) -> TLSRecord? {
        guard TLSDecoder.looksLikeTLSRecord(data) else { return nil }
        let head = Array(data.prefix(5))
        let length = Int(head[3]) << 8 | Int(head[4])
        guard data.count >= 5 + length else { return nil }
        return TLSRecord(
            contentType: head[0], legacyVersion: UInt16(head[1]) << 8 | UInt16(head[2]), declaredLength: length,
            fragment: data.dropFirst(5).prefix(length))
    }
}
