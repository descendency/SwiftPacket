import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// The keys that protect the packets of one side at one level (RFC 9001 section 5, RFC 9369).
public struct QUICPacketKeys: Sendable {
    public let aead: TLS13AEAD
    public let version: UInt32
    private let secret: Data
    private let key: TLS13AEADKey
    private let iv: [UInt8]
    private let header: HeaderKey
    private enum HeaderKey: Sendable {
        case aes(AESBlockCipher)
        case chaCha(Data)
    }

    /// Returns nil if the secret has the wrong size.
    public init?(trafficSecret: Data, aead: TLS13AEAD, version: UInt32) {
        guard trafficSecret.count == (aead.usesSHA384 ? 48 : 32) else { return nil }
        self.init(trafficSecret, aead, version, header: nil)
    }

    private init(_ secret: Data, _ aead: TLS13AEAD, _ version: UInt32, header: HeaderKey?) {
        (self.secret, self.aead, self.version) = (secret, aead, version)
        let expansion = HKDFExpansion(secret: secret, usesSHA384: aead.usesSHA384)
        func expand(_ label: String, _ length: Int) -> Data {
            expansion.label(Self.prefix(version) + label, length: length)
        }
        key = TLS13AEADKey(aead, expand("key", aead.keyLength))!
        iv = Array(expand("iv", 12))
        if let header {
            self.header = header
        } else {
            let bytes = expand("hp", aead.keyLength)
            self.header = aead == .chacha20Poly1305 ? .chaCha(bytes) : .aes(AESBlockCipher(bytes)!)
        }
    }

    private static func prefix(_ version: UInt32) -> String { version == QUICDecoder.version2 ? "quicv2 " : "quic " }

    /// The keys after a key update. The header keys stay the same.
    public func updated() -> QUICPacketKeys {
        let next = TLS13TrafficKeys.hkdfExpandLabel(
            prk: secret, label: Self.prefix(version) + "ku", length: secret.count, useSHA384: aead.usesSHA384)
        return QUICPacketKeys(next, aead, version, header: header)
    }

    /// The keys of Initial packets, which follow from the first connection ID of the client.
    static func initial(_ connectionID: Data, version: UInt32) -> [QUICPacketKeys] {
        let salt = version == QUICDecoder.version2 ? QUICDecoder.v2InitialSalt : QUICDecoder.v1InitialSalt
        let secret = Data(HMAC<SHA256>.authenticationCode(for: connectionID, using: SymmetricKey(data: salt)))
        let expansion = HKDFExpansion(secret: secret, usesSHA384: false)
        return ["client in", "server in"].map {
            QUICPacketKeys(expansion.label($0, length: 32), .aes128GCM, version, header: nil)
        }
    }

    /// Removes the protection of the header. Returns the plain header and the packet number.
    func openHeader(_ packet: Data, numberAt place: Int, largest: UInt64?) -> (header: Data, number: UInt64)? {
        guard place + 20 <= packet.count else { return nil }
        let start = packet.startIndex
        let sample = packet.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: place + 4, as: SIMD16<UInt8>.self) }
        let mask: SIMD16<UInt8>
        switch self.header {
        case .aes(let cipher): mask = cipher.encrypt(sample)
        case .chaCha(let key):
            mask = SIMD16(ChaCha20.block(key: key, input: (0..<16).map { sample[$0] }).prefix(16))
        }
        var first = packet[start]
        first ^= mask[0] & (first & 0x80 != 0 ? 0x0F : 0x1F)
        let length = Int(first & 3) + 1
        var header = Data(packet[start..<(start + place + length)])
        header[0] = first
        var value: UInt64 = 0
        for index in 0..<length {
            header[place + index] ^= mask[index + 1]
            value = value << 8 | UInt64(header[place + index])
        }
        return (header, Self.number(value, bits: length * 8, expected: largest.map { $0 + 1 } ?? 0))
    }

    /// The full number for its last bits, nearest to the expected one (RFC 9000 appendix A.3).
    static func number(_ value: UInt64, bits: Int, expected: UInt64) -> UInt64 {
        let window: UInt64 = 1 << UInt64(bits)
        let candidate = expected & ~(window - 1) | value
        if candidate + window / 2 <= expected, candidate < 1 << 62 - window { return candidate + window }
        if candidate > expected + window / 2, candidate >= window { return candidate - window }
        return candidate
    }

    /// Opens the payload after its plain header.
    func openPayload(_ packet: Data, header: Data, number: UInt64) -> Data? {
        let start = packet.startIndex + header.count
        guard packet.endIndex - start >= aead.tagLength else { return nil }
        var nonce = iv
        for index in 0..<8 { nonce[11 - index] ^= UInt8(truncatingIfNeeded: number >> UInt64(8 * index)) }
        let end = packet.endIndex - aead.tagLength
        return key.open(packet[start..<end], tag: packet[end...], nonce: nonce, authenticating: header)
    }
}

/// One packet of a QUIC connection, opened if its keys are known.
public struct QUICPacket: Sendable {
    public enum Kind: Sendable, Hashable {
        case initial
        /// Data that goes out before the handshake has ended.
        case zeroRTT
        case handshake
        case retry
        case versionNegotiation
        case oneRTT
        case statelessReset
    }
    /// Bytes of a stream in order. Repeated ones are left out.
    ///
    /// If the server refuses the early data of a client, the client sends its streams again
    /// from their start. Forget what its `zeroRTT` packets brought once the
    /// EncryptedExtensions message comes without extension 42.
    public struct StreamData: Sendable, Equatable {
        public let streamID: UInt64
        public let bytes: Data
        /// Whether these are the last bytes of the stream in this direction.
        public let isFinal: Bool
    }

    public let kind: Kind
    public let fromServer: Bool
    /// The version of a packet with a long header. Zero is a version negotiation.
    public internal(set) var version: UInt32?
    public internal(set) var destinationConnectionID = Data()
    public internal(set) var sourceConnectionID = Data()
    /// The token of an Initial or a Retry packet.
    public internal(set) var token = Data()
    /// What a server can use, in a version negotiation.
    public internal(set) var supportedVersions: [UInt32] = []
    /// Whether the tag of a Retry packet fits the first packet of the client.
    public internal(set) var hasValidRetryTag = false

    /// The number of an opened packet.
    public internal(set) var number: UInt64?
    public internal(set) var spinBit = false
    /// The key phase bit, which changes with each key update.
    public internal(set) var keyPhase = false
    public internal(set) var frames: [QUICFrame] = []
    /// What follows the last frame that could be read.
    public internal(set) var unreadFrames = Data()
    /// Messages of TLS that this packet completes.
    public internal(set) var handshakeMessages: [TLSHandshakeMessage] = []
    public internal(set) var streams: [StreamData] = []
    public var isOpened: Bool { number != nil }

    init(_ kind: Kind, fromServer: Bool) { (self.kind, self.fromServer) = (kind, fromServer) }
}

/// Follows a QUIC connection and opens its packets with the secrets of a key log.
///
/// Give it the UDP payloads of both sides in the order in which they arrived, from the first one.
/// Initial packets open without a key log. Versions 1 and 2 are known.
public struct QUICConnection: Sendable {
    public var keyLog: SSLKeyLog
    /// The version of the last packet with a long header.
    public private(set) var version: UInt32?
    public private(set) var cipherSuite: UInt16?
    /// The protocol above, such as `h3` or `doq`, once the server has chosen it.
    public private(set) var applicationProtocol: String?
    /// How many times each side has changed its keys, the client first.
    public private(set) var keyUpdateCounts = [0, 0]

    private var clientRandom: Data?
    private var initialID: Data?
    private var initialKeys: [UInt32: [QUICPacketKeys]] = [:]
    private var handshakeKeys: [QUICPacketKeys?] = [nil, nil]
    private var earlyKeys: QUICPacketKeys?
    private struct Phase: Sendable {
        var bit = false
        var current: QUICPacketKeys
        var previous: QUICPacketKeys?
    }
    private var phases: [Phase?] = [nil, nil]
    /// The largest packet number of each side in the three number spaces.
    private var largest: [[UInt64?]] = [[nil, nil], [nil, nil], [nil, nil]]
    /// Connection IDs that each side has given out for packets to itself.
    private var identifiers: [Set<Data>] = [[], []]
    private var resetTokens: [Set<Data>] = [[], []]
    /// TLS messages at the three levels that carry them.
    private var crypto: [[QUICStreamBuffer]]
    private var readers: [[TLSHandshakeReader]]
    private struct StreamKey: Hashable { let id: UInt64, side: Int }
    private var streams: [StreamKey: QUICStreamBuffer] = [:]

    public init(keyLog: SSLKeyLog = .parse("")) {
        self.keyLog = keyLog
        crypto = Array(repeating: Array(repeating: QUICStreamBuffer(maximumGap: 1 << 20), count: 2), count: 3)
        readers = Array(repeating: Array(repeating: TLSHandshakeReader(version: 0x0304), count: 2), count: 3)
    }

    /// Reads the packets of one datagram.
    public mutating func receive(_ datagram: Data, fromServer: Bool) -> [QUICPacket] {
        var packets = [QUICPacket]()
        var rest = datagram
        while let first = rest.first {
            // Some senders fill a datagram with zeros behind its packets.
            if first == 0, rest.allSatisfy({ $0 == 0 }) { break }
            guard first & 0x80 != 0 else {
                packets.append(readShort(rest, fromServer))
                break
            }
            guard let (packet, length) = try? readLong(rest, fromServer) else { break }
            packets.append(packet)
            rest = rest.dropFirst(length)
        }
        return packets
    }

    // MARK: Packets

    private mutating func readLong(_ bytes: Data, _ fromServer: Bool) throws -> (QUICPacket, Int) {
        let side = fromServer ? 1 : 0
        var reader = ByteReader(bytes)
        let first = try reader.readUInt8()
        let version = try reader.readUInt32()
        let destination = Data(try reader.readVector8())
        let source = Data(try reader.readVector8())
        func packet(_ kind: QUICPacket.Kind) -> QUICPacket {
            var packet = QUICPacket(kind, fromServer: fromServer)
            (packet.version, packet.destinationConnectionID, packet.sourceConnectionID) = (version, destination, source)
            return packet
        }
        if version == 0 {
            var result = packet(.versionNegotiation)
            while reader.remaining >= 4 { result.supportedVersions.append(try reader.readUInt32()) }
            return (result, bytes.count)
        }
        guard version == QUICDecoder.version1 || version == QUICDecoder.version2 else {
            throw DecodingError.malformed("QUIC version \(version)")
        }
        self.version = version
        let kinds: [QUICPacket.Kind] = [.initial, .zeroRTT, .handshake, .retry]
        // Version 2 counts the types from one on.
        let kind = kinds[(Int(first >> 4 & 3) + (version == QUICDecoder.version2 ? 3 : 0)) % 4]
        var result = packet(kind)
        if kind == .retry {
            let rest = reader.readRemaining()
            guard rest.count >= 16 else { throw DecodingError.malformed("QUIC Retry") }
            result.token = Data(rest.dropLast(16))
            result.hasValidRetryTag = isValidRetry(bytes, version)
            return (result, bytes.count)
        }
        identifiers[side].insert(source)
        if kind == .initial { result.token = Data(try reader.readQUICBytes()) }
        let length = try reader.readQUICInteger()
        guard length <= UInt64(reader.remaining) else { throw DecodingError.malformed("QUIC packet length") }
        let place = bytes.count - reader.remaining
        let count = place + Int(length)
        let whole = bytes.prefix(count)
        let level: Int
        switch kind {
        case .initial:
            level = 0
            openInitial(&result, whole, place, side)
        case .handshake:
            level = 1
            if let keys = handshakeKeys[side] ?? makeHandshakeKeys(side) {
                handshakeKeys[side] = keys
                _ = open(&result, whole, place, keys, space: 1, side)
            }
        default:
            level = 2
            openEarly(&result, whole, place)
        }
        if result.isOpened { follow(&result, level: level, side) }
        return (result, count)
    }

    private mutating func readShort(_ bytes: Data, _ fromServer: Bool) -> QUICPacket {
        let side = fromServer ? 1 : 0
        var result = QUICPacket(.oneRTT, fromServer: fromServer)
        result.spinBit = bytes.first! & 0x20 != 0
        // The header does not tell the length of the ID, but the receiver chose it before.
        let afterFlags = bytes.dropFirst()
        var known: Data?
        for id in identifiers[1 - side] where id.count >= known?.count ?? 0 && afterFlags.starts(with: id) { known = id }
        if let known {
            result.destinationConnectionID = known
            openPhase(&result, bytes, 1 + known.count, side)
        }
        if result.isOpened {
            follow(&result, level: 2, side)
        } else if bytes.count >= 21, resetTokens[side].contains(Data(bytes.suffix(16))) {
            result = QUICPacket(.statelessReset, fromServer: fromServer)
        }
        return result
    }

    private mutating func open(
        _ result: inout QUICPacket, _ packet: Data, _ place: Int, _ keys: QUICPacketKeys, space: Int, _ side: Int
    ) -> Bool {
        guard let (header, number) = keys.openHeader(packet, numberAt: place, largest: largest[space][side]),
            let payload = keys.openPayload(packet, header: header, number: number)
        else { return false }
        accept(&result, payload, number, space, side)
        return true
    }

    private mutating func accept(
        _ result: inout QUICPacket, _ payload: Data, _ number: UInt64, _ space: Int, _ side: Int
    ) {
        result.number = number
        (result.frames, result.unreadFrames) = QUICFrame.parseAll(payload)
        largest[space][side] = max(largest[space][side] ?? 0, number)
    }

    private mutating func openInitial(_ result: inout QUICPacket, _ packet: Data, _ place: Int, _ side: Int) {
        let version = result.version!
        if let initialID {
            let keys = initialKeys[version] ?? QUICPacketKeys.initial(initialID, version: version)
            initialKeys[version] = keys
            if open(&result, packet, place, keys[side], space: 0, side) { return }
        }
        // The first packet, or the first after a Retry or a version negotiation.
        guard side == 0 else { return }
        let keys = QUICPacketKeys.initial(result.destinationConnectionID, version: version)
        guard open(&result, packet, place, keys[0], space: 0, side) else { return }
        initialID = result.destinationConnectionID
        initialKeys = [version: keys]
        crypto[0] = Array(repeating: QUICStreamBuffer(maximumGap: 1 << 20), count: 2)
        readers[0] = Array(repeating: TLSHandshakeReader(version: 0x0304), count: 2)
    }

    private func makeKeys(_ label: SSLKeyLogLabel) -> QUICPacketKeys? {
        guard let clientRandom, let version, let suite = cipherSuite.flatMap(TLS13AEAD.init(cipherSuite:)),
            let secret = keyLog.secret(forClientRandom: clientRandom, label: label)
        else { return nil }
        return QUICPacketKeys(trafficSecret: secret, aead: suite, version: version)
    }

    private func makeHandshakeKeys(_ side: Int) -> QUICPacketKeys? {
        makeKeys(side == 1 ? .serverHandshakeTrafficSecret : .clientHandshakeTrafficSecret)
    }

    private mutating func openEarly(_ result: inout QUICPacket, _ packet: Data, _ place: Int) {
        guard !result.fromServer, let clientRandom else { return }
        if let earlyKeys {
            _ = open(&result, packet, place, earlyKeys, space: 2, 0)
            return
        }
        guard let secret = keyLog.secret(forClientRandom: clientRandom, label: .clientEarlyTrafficSecret) else { return }
        // The suite belongs to the old session, and the packets do not name it.
        for aead in [TLS13AEAD.aes128GCM, .chacha20Poly1305, .aes256GCM, .aes128CCM] {
            guard let keys = QUICPacketKeys(trafficSecret: secret, aead: aead, version: result.version!) else { continue }
            if open(&result, packet, place, keys, space: 2, 0) {
                earlyKeys = keys
                return
            }
        }
    }

    private mutating func openPhase(_ result: inout QUICPacket, _ packet: Data, _ place: Int, _ side: Int) {
        if phases[side] == nil {
            phases[side] = makeKeys(side == 1 ? .serverTrafficSecret0 : .clientTrafficSecret0).map { Phase(current: $0) }
        }
        guard let phase = phases[side],
            let (header, number) = phase.current.openHeader(packet, numberAt: place, largest: largest[2][side])
        else { return }
        let bit = header[0] & 4 != 0
        let payload: Data
        if bit == phase.bit, let plain = phase.current.openPayload(packet, header: header, number: number) {
            payload = plain
        } else if bit != phase.bit, let plain = phase.previous?.openPayload(packet, header: header, number: number) {
            // A late packet from before the last update.
            payload = plain
        } else {
            guard bit != phase.bit else { return }
            let next = phase.current.updated()
            guard let plain = next.openPayload(packet, header: header, number: number) else { return }
            payload = plain
            phases[side] = Phase(bit: bit, current: next, previous: phase.current)
            keyUpdateCounts[side] += 1
        }
        result.keyPhase = bit
        accept(&result, payload, number, 2, side)
    }

    private func isValidRetry(_ packet: Data, _ version: UInt32) -> Bool {
        guard let initialID else { return false }
        let isSecond = version == QUICDecoder.version2
        let key: [UInt8] = isSecond
            ? [0x8F, 0xB4, 0xB0, 0x1B, 0x56, 0xAC, 0x48, 0xE2, 0x60, 0xFB, 0xCB, 0xCE, 0xAD, 0x7C, 0xCC, 0x92]
            : [0xBE, 0x0C, 0x69, 0x0B, 0x9F, 0x66, 0x57, 0x5A, 0x1D, 0x76, 0x6B, 0x54, 0xE3, 0x68, 0xC8, 0x4E]
        let nonce: [UInt8] = isSecond
            ? [0xD8, 0x69, 0x69, 0xBC, 0x2D, 0x7C, 0x6D, 0x99, 0x90, 0xEF, 0xB0, 0x4A]
            : [0x46, 0x15, 0x99, 0xD3, 0x5D, 0x63, 0x2B, 0xF2, 0x23, 0x98, 0x25, 0xBB]
        let covered = Data([UInt8(initialID.count)]) + initialID + packet.dropLast(16)
        return TLS13AEAD.aes128GCM.open(
            Data(), tag: packet.suffix(16), key: Data(key), nonce: nonce, authenticating: covered) != nil
    }

    // MARK: Contents

    private mutating func follow(_ packet: inout QUICPacket, level: Int, _ side: Int) {
        for frame in packet.frames {
            switch frame {
            case .crypto(let offset, let data):
                let ready = crypto[level][side].add(data, at: offset)
                guard !ready.isEmpty else { continue }
                for message in readers[level][side].receive(ready) {
                    note(message, side)
                    packet.handshakeMessages.append(message)
                }
            case .stream(let id, let offset, let data, let isFinal):
                let key = StreamKey(id: id, side: side)
                let wasComplete = streams[key]?.isComplete == true
                let ready = streams[key, default: QUICStreamBuffer()].add(data, at: offset, isFinal: isFinal)
                let isComplete = streams[key]!.isComplete && !wasComplete
                if !ready.isEmpty || isComplete {
                    packet.streams.append(.init(streamID: id, bytes: ready, isFinal: isComplete))
                }
            case .newConnectionID(_, _, let id, let token):
                identifiers[side].insert(Data(id))
                resetTokens[side].insert(Data(token))
            default: break
            }
        }
    }

    private mutating func note(_ message: TLSHandshakeMessage, _ side: Int) {
        let extensions: [TLSExtension]
        switch message {
        case .clientHello(let hello):
            clientRandom = Data(hello.random)
            return
        case .serverHello(let hello):
            if !hello.isRetryRequest { cipherSuite = hello.cipherSuites.first }
            return
        case .encryptedExtensions(let list):
            extensions = list
            // The server refuses the early data, so the client starts all of its streams again.
            if earlyKeys != nil, !list.contains(where: { $0.type == 42 }) {
                streams = streams.filter { $0.key.side == 1 }
            }
        default: return
        }
        for item in extensions {
            if case .applicationProtocols(let names) = item.content { applicationProtocol = names.first }
            guard case .quicParameters(let parameters) = item.content else { continue }
            if let token = parameters.statelessResetToken { resetTokens[side].insert(Data(token)) }
            if let address = parameters.preferredAddress {
                identifiers[side].insert(Data(address.connectionID))
                resetTokens[side].insert(Data(address.statelessResetToken))
            }
        }
    }
}
