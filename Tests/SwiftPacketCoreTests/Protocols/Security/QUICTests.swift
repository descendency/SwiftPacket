import Foundation
import Testing

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("QUIC — Initial decryption, frames, transport parameters")
struct QUICTests: TLSHelloBuilding {
    /// Encrypts a QUIC v1 Initial packet (client or server) using RFC 9001 Initial keys.
    private static func encryptQUICInitial(
        dcid: Data,
        scid: Data,
        clientOriginalDCID: Data,
        plaintextFrames: Data,
        isClient: Bool,
        packetNumber: UInt8 = 1,
        token: [UInt8] = []
    ) throws -> Data {
        let keys = QUICDecoder.deriveInitialKeys(dcid: clientOriginalDCID, version: 0x0000_0001, isClient: isClient)
        let pnBytes = Data([packetNumber])
        let payloadLen = pnBytes.count + plaintextFrames.count + 16

        // Build unprotected QUIC v1 Initial header (first byte 0xC0 = long, fixed, Initial, 1-byte PN).
        var header = Data([0xC0, 0x00, 0x00, 0x00, 0x01])
        header.append(UInt8(dcid.count))
        header.append(dcid)
        header.append(UInt8(scid.count))
        header.append(scid)
        header.append(UInt8(token.count))
        header.append(contentsOf: token)
        // 2-byte varint length (0x4000 | payloadLen)
        header.append(UInt8(0x40 | ((payloadLen >> 8) & 0x3F)))
        header.append(UInt8(payloadLen & 0xFF))
        let pnOffset = header.count
        header.append(pnBytes)

        // AEAD AES-128-GCM seal with nonce = iv XOR packetNumber
        var nonceBytes = Array(keys.iv)
        nonceBytes[nonceBytes.count - 1] ^= packetNumber
        let nonce = try AES.GCM.Nonce(data: nonceBytes)
        let sealed = try AES.GCM.seal(
            plaintextFrames, using: SymmetricKey(data: keys.key), nonce: nonce, authenticating: header)
        var ciphertext = sealed.ciphertext
        ciphertext.append(sealed.tag)

        // Header protection: sample starts at pnOffset + 4
        var packet = header
        packet.append(ciphertext)
        let sampleStart = pnOffset + 4
        let sample = SIMD16(packet[sampleStart..<(sampleStart + 16)])
        let mask = AES128Block.encrypt(sample, key: SIMD16(keys.hp))
        packet[0] ^= (mask[0] & 0x0F)
        packet[pnOffset] ^= mask[1]
        return packet
    }

    @Test("Initial keys match HKDF for connection IDs of any length")
    func initialKeysMatchHKDF() {
        func label(_ name: String, length: Int) -> Data {
            Data([0, UInt8(length), UInt8(6 + name.utf8.count)]) + Data("tls13 \(name)".utf8) + [0]
        }
        func expand(_ secret: SymmetricKey, _ name: String, length: Int) -> SymmetricKey {
            HKDF<SHA256>.expand(
                pseudoRandomKey: secret, info: label(name, length: length), outputByteCount: length)
        }
        func bytes(_ key: SymmetricKey) -> Data { key.withUnsafeBytes { Data($0) } }

        let versions: [(UInt32, salt: Data, prefix: String)] = [
            (QUICDecoder.version1, QUICDecoder.v1InitialSalt, "quic"),
            (QUICDecoder.version2, QUICDecoder.v2InitialSalt, "quicv2"),
        ]
        for (version, salt, prefix) in versions {
            for length in [0, 1, 8, 20, 63, 64, 65, 200] {
                let dcid = Data((0..<length).map { UInt8(truncatingIfNeeded: $0 * 7 + 3) })
                for isClient in [true, false] {
                    let initial = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: dcid), salt: salt)
                    let secret = expand(SymmetricKey(data: initial), isClient ? "client in" : "server in", length: 32)
                    let keys = QUICDecoder.deriveInitialKeys(dcid: dcid, version: version, isClient: isClient)
                    #expect(keys.key == bytes(expand(secret, "\(prefix) key", length: 16)))
                    #expect(keys.iv == bytes(expand(secret, "\(prefix) iv", length: 12)))
                    #expect(keys.hp == bytes(expand(secret, "\(prefix) hp", length: 16)))
                }
            }
        }
    }

    @Test("AES128Block matches FIPS 197 vector and QUIC key derivation matches RFC 9001 Appendix A.1")
    func quicCryptoVectors() {
        // FIPS 197 Appendix B:
        let key: [UInt8] = [
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
            0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
        ]
        let pt: [UInt8] = [
            0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D,
            0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37, 0x07, 0x34,
        ]
        let expectedCT: [UInt8] = [
            0x39, 0x25, 0x84, 0x1D, 0x02, 0xDC, 0x09, 0xFB,
            0xDC, 0x11, 0x85, 0x97, 0x19, 0x6A, 0x0B, 0x32,
        ]
        #expect(AES128Block.encrypt(SIMD16(pt), key: SIMD16(key)) == SIMD16(expectedCT))

        // RFC 9001 Appendix A.1: DCID = 0x8394c8f03e515708
        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let keys = QUICDecoder.deriveInitialKeys(dcid: dcid, version: QUICDecoder.version1)
        #expect(keys.key == Data([0x1F, 0x36, 0x96, 0x13, 0xDD, 0x76, 0xD5, 0x46, 0x77, 0x30, 0xEF, 0xCB, 0xE3, 0xB1, 0xA2, 0x2D]))
        #expect(keys.iv == Data([0xFA, 0x04, 0x4B, 0x2F, 0x42, 0xA3, 0xFD, 0x3B, 0x46, 0xFB, 0x25, 0x5C]))
        #expect(keys.hp == Data([0x9F, 0x50, 0x44, 0x9E, 0x04, 0xA0, 0xE8, 0x10, 0x28, 0x3A, 0x1E, 0x99, 0x33, 0xAD, 0xED, 0xD2]))
    }

    @Test("QUIC v1 Initial packet decrypts CRYPTO frame and extracts ClientHello SNI & q13d JA4")
    func quicInitialEndToEnd() throws {
        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let scid = Data([0x01, 0x02, 0x03, 0x04])
        let (key, iv, hp) = QUICDecoder.deriveInitialKeys(dcid: dcid, version: QUICDecoder.version1)

        // Build TLS ClientHello inside a QUIC CRYPTO frame (type 0x06, offset 0, len varint, bytes).
        let chHandshake = TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody())
        var plaintext = Data([0x06, 0x00])  // CRYPTO frame, offset 0
        // 2-byte varint length (0x4000 | len)
        plaintext.append(UInt8(0x40 | ((chHandshake.count >> 8) & 0x3F)))
        plaintext.append(UInt8(chHandshake.count & 0xFF))
        plaintext.append(contentsOf: chHandshake)
        // Pad so sample has >= 16 bytes.
        plaintext.append(Data(repeating: 0, count: 32))

        let pn: UInt32 = 2
        let pnBytes: [UInt8] = [0x00, 0x00, 0x00, UInt8(pn)]  // 4-byte PN (pnLen = 4 -> low 2 bits = 3)
        let payloadLength = pnBytes.count + plaintext.count + 16  // PN + ciphertext + 16B GCM tag

        var header = Data()
        header.append(0xC3)  // Long Header (0x80) | Fixed (0x40) | Initial (0x00) | PN len 4 (0x03)
        header.append(contentsOf: [0x00, 0x00, 0x00, 0x01])  // QUIC v1
        header.append(UInt8(dcid.count))
        header.append(dcid)
        header.append(UInt8(scid.count))
        header.append(scid)
        header.append(0x00)  // token length 0
        header.append(UInt8(0x40 | ((payloadLength >> 8) & 0x3F)))
        header.append(UInt8(payloadLength & 0xFF))
        let pnOffset = header.count
        header.append(contentsOf: pnBytes)

        var nonceBytes = Array(iv)
        nonceBytes[11] ^= UInt8(pn)
        let sealed = try AES.GCM.seal(
            plaintext, using: SymmetricKey(data: key),
            nonce: try AES.GCM.Nonce(data: nonceBytes), authenticating: header)
        let ctAndTag = sealed.ciphertext + sealed.tag

        // Apply header protection.
        let sample = SIMD16(ctAndTag.prefix(16))  // sample starts 4 bytes after pnOffset = start of ciphertext
        let mask = AES128Block.encrypt(sample, key: SIMD16(hp))
        var protectedHeader = Array(header)
        protectedHeader[0] ^= (mask[0] & 0x0F)
        for i in 0..<4 { protectedHeader[pnOffset + i] ^= mask[1 + i] }

        let quicPacket = Data(protectedHeader) + ctAndTag
        let udpFrame = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 54321, destinationPort: 443),
            Payload(quicPacket),
        ])

        let decoded = Packet.decode(udpFrame, startingAt: .ipv4, using: .standard)
        #expect(decoded.summary == "IPv4 | UDP | QUIC")
        let quic = try #require(decoded.layer(QUIC.self))
        #expect(quic.packetType == .initial)
        #expect(quic.version == QUICDecoder.version1)
        #expect(quic.destinationConnectionID == dcid)
        #expect(quic.serverName == "example.com")
        #expect(quic.ja4 == "q13d0306h2_40b44b994229_fb71836bce29")
    }

    @Test("SP-01 & SP-04: QUIC ACK + CRYPTO extraction, unknown-frame stop, and Transport Parameters / CYU")
    func quicFramesAndTransportParameters() throws {
        // Build QUIC transport parameters:
        // id=0x04 (initial_max_data)=0x4400 (1024), id=0x06 (bidi_remote)=0x10, id=0x03 (max_udp_payload_size)=0x44B0 (1200)
        let qtp = Data([
            0x04, 0x02, 0x44, 0x00,  // initial_max_data = 1024
            0x03, 0x02, 0x44, 0xB0,  // max_udp_payload_size = 1200
            0x06, 0x01, 0x10,        // initial_max_stream_data_bidi_remote = 16
        ])
        let chBody = Self.buildTLSClientHelloBody(sni: "quic.example.org", alpn: "h3", quicTransportParams: qtp)
        var hs = Data([0x01, UInt8((chBody.count >> 16) & 0xFF), UInt8((chBody.count >> 8) & 0xFF), UInt8(chBody.count & 0xFF)])
        hs.append(chBody)

        // Build plaintext QUIC frames:
        // 1) PADDING (0x00)
        // 2) ACK frame (0x02): largestAck=5, ackDelay=1, rangeCount=0, firstAckRange=2
        // 3) CRYPTO frame (0x06): offset=0, length=hs.count (2-byte varint), data=hs
        // 4) Unknown frame (0x3F) followed by bogus 0x06 bytes that MUST NOT be parsed!
        var frames = Data([0x00, 0x02, 0x05, 0x01, 0x00, 0x02])
        frames.append(0x06)  // CRYPTO
        frames.append(0x00)  // offset 0
        frames.append(contentsOf: [UInt8(0x40 | ((hs.count >> 8) & 0x3F)), UInt8(hs.count & 0xFF)])
        frames.append(hs)
        frames.append(contentsOf: [0x3F, 0x06, 0x00, 0x02, 0xAA, 0xBB])  // unknown frame -> must exit outer loop!

        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let packetBytes = try Self.encryptQUICInitial(
            dcid: dcid, scid: Data([0x01, 0x02]), clientOriginalDCID: dcid,
            plaintextFrames: frames, isClient: true)

        let decoded = try QUICDecoder().decode(packetBytes)
        let quic = try #require(decoded.layer as? QUIC)
        #expect(quic.cryptoFragments.count == 1)  // SP-01: bogus 0x06 after unknown 0x3F was NOT parsed
        #expect(quic.cryptoFragments[0].offset == 0)
        #expect(quic.clientHello?.serverName == "quic.example.org")
        #expect(quic.clientHello?.alpnProtocols == ["h3"])
        // SP-04: QUIC transport parameters & CYU
        let tp = try #require(quic.quicTransportParameters)
        #expect(tp.initialMaxData == 1024)
        #expect(tp.maxUDPPayloadSize == 1200)
        #expect(tp.parameterIDs == [0x04, 0x03, 0x06])
        #expect(tp.cyuString(version: 1) == "1,4-3-6")
        #expect(quic.cyu?.count == 32)  // MD5 hex
    }

    @Test("SP-02: QUIC exposes decrypted cryptoFragments even when ClientHello is fragmented across datagrams")
    func quicFragmentedCryptoExposure() throws {
        let chBody = Self.buildTLSClientHelloBody(sni: "pq.example.com", alpn: "h3")
        var hs = Data([0x01, UInt8((chBody.count >> 16) & 0xFF), UInt8((chBody.count >> 8) & 0xFF), UInt8(chBody.count & 0xFF)])
        hs.append(chBody)

        // Only send the first half of the ClientHello (simulating post-quantum X25519MLKEM768 split)
        let splitPoint = hs.count / 2
        let part1 = hs.prefix(splitPoint)
        var frames1 = Data([0x06, 0x00])  // CRYPTO offset 0
        frames1.append(contentsOf: [UInt8(0x40 | ((part1.count >> 8) & 0x3F)), UInt8(part1.count & 0xFF)])
        frames1.append(part1)

        let dcid = Data([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
        let pkt1 = try Self.encryptQUICInitial(
            dcid: dcid, scid: Data(), clientOriginalDCID: dcid, plaintextFrames: frames1, isClient: true)
        let quic1 = try #require(try QUICDecoder().decode(pkt1).layer as? QUIC)
        #expect(quic1.clientHello == nil)  // incomplete in single packet
        #expect(quic1.cryptoFragments.count == 1)
        #expect(quic1.cryptoFragments[0].offset == 0)
        #expect(quic1.cryptoFragments[0].data == Data(part1))
    }

    @Test("an Initial is tried with client keys only when a client can have sent it")
    func shortConnectionIDs() throws {
        let frames = Data([0x06, 0x00, 0x04, 1, 2, 3, 4]) + Data(repeating: 0, count: 32)
        func fragments(connectionID: Data, token: [UInt8]) throws -> Int {
            let packet = try Self.encryptQUICInitial(
                dcid: connectionID, scid: Data(), clientOriginalDCID: connectionID,
                plaintextFrames: frames, isClient: true, token: token)
            let layer = try #require(QUICDecoder().decode(packet).layer as? QUIC)
            #expect(layer.packetType == .initial)
            #expect(layer.token == Data(token))
            return layer.cryptoFragments.count
        }
        #expect(try fragments(connectionID: Data(1...8), token: []) == 1)
        // A server picks the ID a client uses after a Retry, of any length.
        #expect(try fragments(connectionID: Data(1...4), token: [9, 9]) == 1)
        #expect(try fragments(connectionID: Data(), token: [9]) == 1)
        // A client's own first ID has at least 8 bytes (RFC 9000 §7.2).
        #expect(try fragments(connectionID: Data(1...7), token: []) == 0)
        #expect(try fragments(connectionID: Data(), token: []) == 0)
    }

    @Test("SP-03: QUIC Server Initial decryption recovers TLSServerHello and q13 JA4S")
    func quicServerInitialDecryption() throws {
        let shBody = Self.buildTLSServerHelloBody(cipher: 0x1301, isTLS13: true)
        var hs = Data([0x02, UInt8((shBody.count >> 16) & 0xFF), UInt8((shBody.count >> 8) & 0xFF), UInt8(shBody.count & 0xFF)])
        hs.append(shBody)

        var frames = Data([0x02, 0x00, 0x00, 0x00, 0x00])  // ACK
        frames.append(0x06)  // CRYPTO
        frames.append(0x00)  // offset 0
        frames.append(contentsOf: [UInt8(0x40 | ((hs.count >> 8) & 0x3F)), UInt8(hs.count & 0xFF)])
        frames.append(hs)

        let clientOriginalDCID = Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02])
        let serverPkt = try Self.encryptQUICInitial(
            dcid: Data([0x01, 0x02]), scid: Data([0x99, 0x88]),
            clientOriginalDCID: clientOriginalDCID, plaintextFrames: frames, isClient: false)

        let decrypted = try #require(
            QUICDecoder.decryptServerInitial(
                packet: serverPkt, clientDCID: clientOriginalDCID, version: 0x0000_0001))
        #expect(decrypted.serverHello?.cipherSuite == 0x1301)
        #expect(decrypted.ja4s?.hasPrefix("q13") == true)
        #expect(decrypted.cryptoFragments.count == 1)
    }

    @Test("Version Negotiation may carry connection IDs over 20 bytes; v1 may not")
    func longConnectionIDs() throws {
        let id = [UInt8](repeating: 7, count: 24)
        var negotiation: [UInt8] = [0xC0, 0, 0, 0, 0]
        negotiation += [24] + id
        negotiation += [24] + id
        negotiation += [0, 0, 0, 1]
        let quic = try #require(try QUICDecoder().decode(Data(negotiation)).layer as? QUIC)
        #expect(quic.packetType == .versionNegotiation)
        #expect(quic.destinationConnectionID == Data(id))
        #expect(quic.sourceConnectionID == Data(id))

        let initial: [UInt8] = [0xC0, 0, 0, 0, 1, 24] + id + [0, 0, 0]
        #expect(throws: DecodingError.self) { _ = try QUICDecoder().decode(Data(initial)) }
    }
}
