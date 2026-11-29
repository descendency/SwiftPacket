import Foundation
import Testing
import SwiftPacketCapture
@testable import SwiftPacketCore
import SwiftPacketReassembly
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

@Suite("Consolidated SwiftPacket Improvements (SP-01 through SP-40)")
struct ConsolidatedImprovementsTests {

    // MARK: - Helpers

    private static func buildTLSClientHelloBody(
        sni: String = "example.com",
        alpn: String = "h3",
        quicTransportParams: Data? = nil,
        isDTLS: Bool = false
    ) -> Data {
        var exts = Data()
        // SNI (0x0000)
        let hostBytes = Data(sni.utf8)
        let sniListLen = 3 + hostBytes.count
        var sniBody = Data([
            UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF),
            0x00,
            UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF),
        ])
        sniBody.append(hostBytes)
        exts.append(contentsOf: [0x00, 0x00, UInt8(sniBody.count >> 8), UInt8(sniBody.count & 0xFF)])
        exts.append(sniBody)

        // ALPN (0x0010)
        let alpnBytes = Data(alpn.utf8)
        let alpnListLen = 1 + alpnBytes.count
        var alpnBody = Data([UInt8(alpnListLen >> 8), UInt8(alpnListLen & 0xFF), UInt8(alpnBytes.count)])
        alpnBody.append(alpnBytes)
        exts.append(contentsOf: [0x00, 0x10, UInt8(alpnBody.count >> 8), UInt8(alpnBody.count & 0xFF)])
        exts.append(alpnBody)

        // supported_versions (0x002B): TLS 1.3 (0x0304) or DTLS 1.3 (0xFEFC)
        let verBytes: [UInt8] = isDTLS ? [0x02, 0xFE, 0xFC] : [0x02, 0x03, 0x04]
        exts.append(contentsOf: [0x00, 0x2B, 0x00, UInt8(verBytes.count)] + verBytes)

        // quic_transport_parameters (0x0039)
        if let qtp = quicTransportParams {
            exts.append(contentsOf: [0x00, 0x39, UInt8(qtp.count >> 8), UInt8(qtp.count & 0xFF)])
            exts.append(qtp)
        }

        var body = Data()
        if isDTLS {
            body.append(contentsOf: [0xFE, 0xFD])  // DTLS 1.2 legacy version
        } else {
            body.append(contentsOf: [0x03, 0x03])  // TLS 1.2 legacy version
        }
        body.append(Data(repeating: 0x11, count: 32))  // random
        body.append(0x00)  // session_id len
        if isDTLS {
            body.append(0x00)  // DTLS cookie len
        }
        body.append(contentsOf: [0x00, 0x04, 0x13, 0x01, 0x13, 0x02])  // cipher suites
        body.append(contentsOf: [0x01, 0x00])  // compression methods
        body.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        body.append(exts)
        return body
    }

    private static func buildTLSServerHelloBody(cipher: UInt16 = 0x1301, isTLS13: Bool = true) -> Data {
        var body = Data([0x03, 0x03])
        body.append(Data(repeating: 0x22, count: 32))  // random
        body.append(0x00)  // session id
        body.append(contentsOf: [UInt8(cipher >> 8), UInt8(cipher & 0xFF)])
        body.append(0x00)  // compression
        var exts = Data()
        if isTLS13 {
            // supported_versions (0x002B): 0x0304
            exts.append(contentsOf: [0x00, 0x2B, 0x00, 0x02, 0x03, 0x04])
        }
        body.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        body.append(exts)
        return body
    }

    /// Encrypts a QUIC v1 Initial packet (client or server) using RFC 9001 Initial keys.
    private static func encryptQUICInitial(
        dcid: Data,
        scid: Data,
        clientOriginalDCID: Data,
        plaintextFrames: Data,
        isClient: Bool,
        packetNumber: UInt8 = 1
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
        header.append(0x00)  // token length 0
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
        let sample = Array(packet[sampleStart..<(sampleStart + 16)])
        let mask = AES128Block.encrypt(block: sample, key: Array(keys.hp))
        packet[0] ^= (mask[0] & 0x0F)
        packet[pnOffset] ^= mask[1]
        return packet
    }

    // MARK: - SP-01, SP-02, SP-03, SP-04: QUIC Decoding & TLS Handshake Visibility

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

    // MARK: - SP-05, SP-06, SP-07, SP-08: TLS, DTLS & Offline Decryption

    @Test("SP-05 & SP-06: Public TLSClientHello.parse/TLSServerHello.parse and standalone TLSCipherSuite/TLSVersion")
    func publicTLSParsersAndNames() throws {
        let ch = try #require(TLSClientHello.parse(Self.buildTLSClientHelloBody(sni: "api.test", alpn: "h2")))
        #expect(ch.serverName == "api.test")
        #expect(ch.alpnProtocols == ["h2"])

        let sh = try #require(TLSServerHello.parse(Self.buildTLSServerHelloBody(cipher: 0x1302)))
        #expect(sh.cipherSuite == 0x1302)
        #expect(TLSCipherSuite.name(for: 0x1301) == "TLS_AES_128_GCM_SHA256")
        #expect(TLSCipherSuite.name(for: 0x1302) == "TLS_AES_256_GCM_SHA384")
        #expect(TLSCipherSuite.name(for: 0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        #expect(TLSVersion.name(for: 0x0304) == "TLS 1.3")
        #expect(TLSVersion.name(for: 0xFEFD) == "DTLS 1.2")
    }

    @Test("SP-07: DTLS 1.2/1.3 record decoding, fragmented handshake reassembly, and d13 JA4")
    func dtlsRecordDecoding() throws {
        let chBody = Self.buildTLSClientHelloBody(sni: "webrtc.example.com", alpn: "webrtc", isDTLS: true)
        let split = chBody.count / 2
        let frag1Body = chBody.prefix(split)
        let frag2Body = chBody.dropFirst(split)

        func dtlsRecord(epoch: UInt16, seq: UInt64, fragOffset: Int, fragBody: Data) -> Data {
            var hs = Data([0x01])  // ClientHello
            hs.append(contentsOf: [UInt8((chBody.count >> 16) & 0xFF), UInt8((chBody.count >> 8) & 0xFF), UInt8(chBody.count & 0xFF)])
            hs.append(contentsOf: [0x00, 0x00])  // message_seq = 0
            hs.append(contentsOf: [UInt8((fragOffset >> 16) & 0xFF), UInt8((fragOffset >> 8) & 0xFF), UInt8(fragOffset & 0xFF)])
            hs.append(contentsOf: [UInt8((fragBody.count >> 16) & 0xFF), UInt8((fragBody.count >> 8) & 0xFF), UInt8(fragBody.count & 0xFF)])
            hs.append(fragBody)

            var rec = Data([0x16, 0xFE, 0xFD])  // Handshake, DTLS 1.2 record version
            rec.append(contentsOf: [UInt8(epoch >> 8), UInt8(epoch & 0xFF)])
            for shift in stride(from: 40, through: 0, by: -8) {
                rec.append(UInt8((seq >> shift) & 0xFF))
            }
            rec.append(contentsOf: [UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)])
            rec.append(hs)
            return rec
        }

        var datagram = dtlsRecord(epoch: 0, seq: 0, fragOffset: 0, fragBody: Data(frag1Body))
        datagram.append(dtlsRecord(epoch: 0, seq: 1, fragOffset: split, fragBody: Data(frag2Body)))

        #expect(DTLSDecoder.looksLikeDTLSRecord(datagram))
        let dtls = try #require(try DTLSDecoder().decode(datagram).layer as? DTLS)
        #expect(dtls.records.count == 2)
        #expect(dtls.clientHello?.serverName == "webrtc.example.com")
        #expect(dtls.ja4?.hasPrefix("d13d") == true)
    }

    @Test("SP-08: Offline TLS 1.3 and TLS 1.2 record decryption using SSLKeyLog")
    func offlineTLSDecryption() throws {
        let clientRandom = Data(repeating: 0xAB, count: 32)
        let trafficSecret = Data(repeating: 0xCD, count: 32)
        let masterSecret = Data(repeating: 0xEF, count: 48)
        let keyLogText = """
            # Comment line
            CLIENT_TRAFFIC_SECRET_0 \(clientRandom.map { String(format: "%02x", $0) }.joined()) \(trafficSecret.map { String(format: "%02x", $0) }.joined())
            CLIENT_RANDOM \(clientRandom.map { String(format: "%02x", $0) }.joined()) \(masterSecret.map { String(format: "%02x", $0) }.joined())
            """
        let keyLog = SSLKeyLog.parse(keyLogText)
        #expect(keyLog.secret(forClientRandom: clientRandom, label: .clientTrafficSecret0) == trafficSecret)
        #expect(keyLog.secret(forClientRandom: clientRandom, label: .clientRandom) == masterSecret)

        // TLS 1.3 round-trip (AES-128-GCM-SHA256)
        let keys13 = try #require(TLS13TrafficKeys(trafficSecret: trafficSecret, aead: .aes128GCM))
        let plaintext13 = Data("GET /secret HTTP/2\r\n".utf8)
        var innerPlaintext = plaintext13
        innerPlaintext.append(0x17)  // ApplicationData inner content type
        innerPlaintext.append(contentsOf: [0x00, 0x00])  // zero padding
        let seq13: UInt64 = 3
        var nonce13 = Array(keys13.iv)
        for i in 0..<8 { nonce13[nonce13.count - 1 - i] ^= UInt8((seq13 >> (i * 8)) & 0xFF) }
        let ctLen = innerPlaintext.count + 16
        let aad13 = Data([0x17, 0x03, 0x03, UInt8(ctLen >> 8), UInt8(ctLen & 0xFF)])
        let sealed13 = try AES.GCM.seal(
            innerPlaintext, using: SymmetricKey(data: keys13.key),
            nonce: try AES.GCM.Nonce(data: nonce13), authenticating: aad13)
        var payload13 = sealed13.ciphertext
        payload13.append(sealed13.tag)

        let decrypted13 = try #require(keys13.decryptRecord(
            contentType: 0x17, legacyVersion: 0x0303, ciphertext: payload13, sequenceNumber: seq13))
        #expect(decrypted13.contentType == 0x17)
        #expect(decrypted13.plaintext == plaintext13)

        // TLS 1.2 round-trip (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F)
        let serverRandom = Data(repeating: 0x33, count: 32)
        let keyBlock12 = try #require(TLS12KeyBlock.derive(
            masterSecret: masterSecret, clientRandom: clientRandom,
            serverRandom: serverRandom, cipherSuite: 0xC02F))
        let explicitIV = Data([1, 2, 3, 4, 5, 6, 7, 8])
        var nonce12 = keyBlock12.clientWriteIV
        nonce12.append(explicitIV)
        let plaintext12 = Data("hello tls 1.2".utf8)
        let seq12: UInt64 = 1
        let aad12 = Data([0, 0, 0, 0, 0, 0, 0, 1, 0x17, 0x03, 0x03, UInt8(plaintext12.count >> 8), UInt8(plaintext12.count & 0xFF)])
        let sealed12 = try AES.GCM.seal(
            plaintext12, using: SymmetricKey(data: keyBlock12.clientWriteKey),
            nonce: try AES.GCM.Nonce(data: nonce12), authenticating: aad12)
        var recordPayload12 = explicitIV
        recordPayload12.append(sealed12.ciphertext)
        recordPayload12.append(sealed12.tag)

        let decrypted12 = try #require(keyBlock12.decryptRecord(
            contentType: 0x17, version: 0x0303, fragment: recordPayload12,
            sequenceNumber: seq12, isClient: true))
        #expect(decrypted12 == plaintext12)
    }

    // MARK: - SP-09, SP-10, SP-11, SP-12, SP-13: HTTP, HTTP/2 & SSH Framing

    @Test("SP-09, SP-10, SP-11: HTTP chunk framer, repeated headers(named:), and framing anomalies")
    func httpChunkRepeatedHeadersAndAnomalies() throws {
        // SP-09: Chunked framer
        let chunked = Data("5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\nX-Trailer: ok\r\n\r\n".utf8)
        var offset = 0
        guard case let .chunk(d1, c1) = HTTPChunkFramer.parseChunk(chunked[offset...]) else {
            Issue.record("Expected first chunk"); return
        }
        #expect(String(decoding: d1, as: UTF8.self) == "Hello")
        offset += c1

        guard case let .chunk(d2, c2) = HTTPChunkFramer.parseChunk(chunked[offset...]) else {
            Issue.record("Expected second chunk"); return
        }
        #expect(String(decoding: d2, as: UTF8.self) == " World")
        offset += c2

        guard case let .finalChunk(trailers, c3) = HTTPChunkFramer.parseChunk(chunked[offset...]) else {
            Issue.record("Expected final chunk"); return
        }
        #expect(trailers == [HTTPHeader(name: "X-Trailer", value: "ok")])
        #expect(offset + c3 == chunked.count)
        #expect(HTTPChunkFramer.parseChunk(Data("ZZZ\r\n".utf8)) == .malformed)
        #expect(HTTPChunkFramer.parseChunk(Data("5\r\nHel".utf8)) == .incomplete)

        // SP-10 & SP-11: Repeated headers + anomalies (CL+TE conflict, multiple differing CL, bare LF)
        let smuggling = Data(
            "POST /admin HTTP/1.1\nHost: victim\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nContent-Length: 12\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
                .utf8)
        guard case let .message(msg) = HTTPFramer.parse(smuggling) else {
            Issue.record("Expected HTTPMessage"); return
        }
        #expect(msg.headers(named: "set-cookie") == ["a=1", "b=2"])
        #expect(msg.anomalies.contains(.bareLineFeed))
        #expect(msg.anomalies.contains(.conflictingContentLengthAndTransferEncoding))
        #expect(msg.anomalies.contains(.duplicateContentLength))
        #expect(msg.anomalies.contains(.multipleDifferentContentLengths))
    }

    @Test("SP-12: HTTP/2 preface detection, frame parsing, and RFC 7541 HPACK (static, dynamic, Huffman)")
    func http2AndHPACK() throws {
        #expect(HTTP2Framer.looksLikeHTTP2Preface(HTTP2.connectionPreface))
        #expect(!HTTP2Framer.looksLikeHTTP2Preface(Data("GET / HTTP/1.1\r\n".utf8)))

        // RFC 7541 Appendix C.4.1 First Request (Huffman-encoded :authority www.example.com)
        // 82 = :method GET, 86 = :scheme http, 84 = :path /, 41 8c f1e3 c2e5 f23a 6ba0 ab90 f4ff = :authority www.example.com
        let hpackBlock1 = Data([
            0x82, 0x86, 0x84, 0x41, 0x8C,
            0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF,
        ])
        // Wrap in an HTTP/2 HEADERS frame (type=1, flags=END_HEADERS|END_STREAM=0x05, streamID=1)
        var frameBytes = Data([
            0x00, 0x00, UInt8(hpackBlock1.count), 0x01, 0x05, 0x00, 0x00, 0x00, 0x01,
        ])
        frameBytes.append(hpackBlock1)

        guard case let .frame(frame, consumed) = HTTP2Framer.parseFrame(frameBytes) else {
            Issue.record("Expected HTTP2Frame"); return
        }
        #expect(consumed == frameBytes.count)
        #expect(frame.header.type == .headers)
        #expect(frame.header.streamID == 1)
        let block = try #require(frame.headerBlockFragment)

        var table = HPACKDynamicTable()
        let headers1 = try HPACKDecoder.decode(block, dynamicTable: &table)
        #expect(headers1 == [
            HTTPHeader(name: ":method", value: "GET"),
            HTTPHeader(name: ":scheme", value: "http"),
            HTTPHeader(name: ":path", value: "/"),
            HTTPHeader(name: ":authority", value: "www.example.com"),
        ])
        #expect(table.entries == [HTTPHeader(name: ":authority", value: "www.example.com")])

        // Second request reuses dynamic table entry 62 (0xBE = 0x80 | 62)
        let headers2 = try HPACKDecoder.decode(Data([0x82, 0xBE]), dynamicTable: &table)
        #expect(headers2 == [
            HTTPHeader(name: ":method", value: "GET"),
            HTTPHeader(name: ":authority", value: "www.example.com"),
        ])
    }

    @Test("SP-13: SSHBinaryPacket messageCode framing (skipping IGNORE) and SSHKEXDHReply host-key fingerprint")
    func sshBinaryPacketAndHostKeyReply() throws {
        func wrapSSH(_ payload: Data) -> Data {
            let padLen: UInt8 = 4
            let pktLen = UInt32(1 + payload.count + Int(padLen))
            var out = Data([
                UInt8((pktLen >> 24) & 0xFF), UInt8((pktLen >> 16) & 0xFF),
                UInt8((pktLen >> 8) & 0xFF), UInt8(pktLen & 0xFF),
                padLen,
            ])
            out.append(payload)
            out.append(Data(repeating: 0, count: Int(padLen)))
            return out
        }

        let ignorePkt = wrapSSH(Data([SSHMessageCode.ignore, 0, 0, 0, 0]))
        // Build an SSH_MSG_KEXDH_REPLY (code 31) carrying an ssh-ed25519 host key blob
        let alg = Data("ssh-ed25519".utf8)
        let pub = Data(repeating: 0x42, count: 32)
        let keyBlob = Data([0, 0, 0, UInt8(alg.count)]) + alg + Data([0, 0, 0, 32]) + pub
        var replyPayload = Data([SSHMessageCode.kexDHReply, 0, 0, 0, UInt8(keyBlob.count)])
        replyPayload.append(keyBlob)
        let replyPkt = wrapSSH(replyPayload)

        let stream = ignorePkt + replyPkt
        guard case let .packet(code1, _, consumed1) = SSHBinaryPacket.parse(stream) else {
            Issue.record("Expected IGNORE packet"); return
        }
        #expect(code1 == SSHMessageCode.ignore)
        #expect(SSHMessageCode.isIgnorable(code1))

        guard case let .packet(code2, payload2, _) = SSHBinaryPacket.parse(stream.dropFirst(consumed1)) else {
            Issue.record("Expected KEXDH_REPLY packet"); return
        }
        #expect(code2 == SSHMessageCode.kexDHReply)
        let reply = try #require(SSHKEXDHReply.parsePayload(payload2))
        #expect(reply.hostKeyAlgorithm == "ssh-ed25519")
        #expect(reply.hostKeyBlob == keyBlob)
        #expect(reply.sha256Fingerprint.hasPrefix("SHA256:"))
        #expect(reply.md5Fingerprint.split(separator: ":").count == 16)
    }

    // MARK: - SP-14..SP-19: Inline Addresses, Fast Slots, Outer Tunnel IP, Encap Constants

    @Test("SP-14, SP-15, SP-16: Inline MACAddress/IPv6Address/Endpoint, Comparable, and zero-alloc IPv6Prefix")
    func inlineAddressesAndPrefixes() throws {
        let mac1 = MACAddress(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
        let mac2 = try #require(MACAddress(string: "00:11:22:33:44:56"))
        #expect(mac1 < mac2)
        #expect(mac1.bytes == [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])

        let v4a = IPv4Address(10, 0, 0, 1)
        let v4b = IPv4Address(10, 0, 0, 2)
        #expect(v4a < v4b)

        let v6a = try #require(IPv6Address(string: "2001:db8::1"))
        let v6b = try #require(IPv6Address(string: "2001:db8::2"))
        #expect(v6a < v6b)
        #expect(v6a.high == 0x2001_0db8_0000_0000 && v6a.low == 1)

        // Endpoint inline equality with raw-bytes constructor
        #expect(Endpoint(v4a) == Endpoint(kind: .ipv4, bytes: [10, 0, 0, 1]))
        #expect(Endpoint(v6a) == Endpoint(kind: .ipv6, bytes: v6a.bytes))
        #expect(Endpoint(mac1) == Endpoint(kind: .mac, bytes: mac1.bytes))
        #expect(Endpoint(port: 443) == Endpoint(kind: .port, bytes: [0x01, 0xBB]))

        // IPv6Prefix bitwise contains across /0, /32, /64, /96, /128
        let p32 = try #require(IPv6Prefix(string: "2001:db8::/32"))
        #expect(p32.contains(v6a))
        #expect(!p32.contains(try #require(IPv6Address(string: "2001:db9::1"))))
        let p96 = try #require(IPv6Prefix(string: "2001:db8:1:2:3:4::/96"))
        #expect(p96.contains(try #require(IPv6Address(string: "2001:db8:1:2:3:4::ffff"))))
        #expect(!p96.contains(try #require(IPv6Address(string: "2001:db8:1:2:3:5::1"))))
    }

    @Test("SP-17, SP-18, SP-19: LinuxSLL2, Q-in-Q non-boxing fast slots, outer tunnel IP retention, and IPProtocol encap")
    func fastSlotsAndOuterTunnelRetention() throws {
        #expect(IPProtocol.ipv4Encap == .ipv4 && IPProtocol.ipv4Encap.rawValue == 4)
        #expect(IPProtocol.ipv6Encap == .ipv6 && IPProtocol.ipv6Encap.rawValue == 41)

        let decoder = StackDecoder()
        var stack = DecodedStack()

        // Q-in-Q (double VLAN) -> zero boxing in overflow!
        let qinqData = try serializeLayers([
            Ethernet(destination: .broadcast, source: .zero, etherType: .qinq),
            Dot1Q(vlanID: 100, etherType: .vlan),
            Dot1Q(vlanID: 200, etherType: .ipv4),
            IPv4(ttl: 64, proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1234, destinationPort: 53),
        ])
        decoder.decode(qinqData, startingAt: .ethernet, into: &stack)
        #expect(stack.vlan?.vlanID == 100)
        #expect(stack.innerVLAN?.vlanID == 200)
        #expect(stack.vlans.map(\.vlanID) == [100, 200])
        #expect(stack.overflow.isEmpty)  // Zero boxed layers!

        // Linux SLL2 (DLT 276) fast slot
        var sll2 = Data([0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00, 0x06,
                         0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x00])
        sll2.append(try serializeLayers([
            IPv4(ttl: 64, proto: .icmp, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
            ICMPv4(type: 8, code: 0),
        ]))
        let sll2Cap = CapturedPacket(
            data: sll2,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 0), captureLength: sll2.count, originalLength: sll2.count),
            linkType: .linuxSLL2)
        decoder.decode(sll2Cap, into: &stack)
        #expect(stack.linuxSLL2?.interfaceIndex == 5)
        #expect(stack.linuxSLL2?.address == Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]))
        #expect(stack.overflow.isEmpty)
        #expect(IPDefragmenter.mayBeFragment(sll2Cap) == false)

        // SP-18: VXLAN tunnel retains outer IPv4 alongside inner IPv6 while isolating L4
        let outerSrc = IPv4Address(172, 16, 0, 1)
        let outerDst = IPv4Address(172, 16, 0, 2)
        let innerSrc = try #require(IPv6Address(string: "2001:db8::10"))
        let innerDst = try #require(IPv6Address(string: "2001:db8::20"))
        let vxlanFrame = try serializeLayers([
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
            IPv4(ttl: 55, proto: .udp, sourceAddress: outerSrc, destinationAddress: outerDst),
            UDP(sourcePort: 50000, destinationPort: 4789),
            VXLAN(vni: 777),
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv6),
            IPv6(nextHeader: .tcp, hopLimit: 64, sourceAddress: innerSrc, destinationAddress: innerDst),
            TCP(sourcePort: 44444, destinationPort: 443, flags: [.syn]),
        ])
        decoder.decode(vxlanFrame, startingAt: .ethernet, into: &stack)
        #expect(stack.isTunneled == true)
        #expect(stack.outerIPv4?.sourceAddress == outerSrc)
        #expect(stack.outerIPv4?.destinationAddress == outerDst)
        #expect(stack.outerIPTTL == 55)
        #expect(stack.isOuterNetworkChecksumValid == true)
        #expect(stack.ipv4 == nil)
        #expect(stack.ipv6?.sourceAddress == innerSrc)
        #expect(stack.udp == nil)  // DONE-01 outer L4 isolation preserved!
        #expect(stack.tcp?.destinationPort == 443)
    }

    // MARK: - SP-20..SP-24: Fingerprints (JA4T/TS, JA4X, JA4H, JA4SSH, DHCP)

    @Test("SP-20..SP-24: JA4T/JA4TS, JA4X, JA4H, JA4SSH, and DHCPv4/v6 fingerprints")
    func fingerprints() throws {
        // SP-20: JA4T / JA4TS
        // Options: MSS(2)=1460, SACKPermitted(4), Timestamp(8), NOP(1), WScale(3)=7
        let tcpOpts = Data([
            2, 4, 0x05, 0xB4,
            4, 2,
            8, 10, 0, 0, 0, 1, 0, 0, 0, 0,
            1,
            3, 3, 7,
        ])
        let syn = TCP(sourcePort: 50000, destinationPort: 443, window: 64240, options: tcpOpts, flags: [.syn])
        #expect(syn.mss == 1460)
        #expect(syn.windowScale == 7)
        #expect(syn.ja4t == "64240_2-4-8-1-3_1460_7")
        #expect(syn.ja4ts == "64240_2-4-8-1-3_1460_7")

        let noOpts = TCP(sourcePort: 50000, destinationPort: 443, window: 8192, flags: [.syn])
        #expect(noOpts.ja4t == "8192_00_00_00")

        // SP-22: JA4H
        let reqBytes = Data(
            "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Test\r\nAccept-Language: en-US,en;q=0.9\r\nReferer: https://ref.example\r\nCookie: z=1; a=2\r\n\r\n"
                .utf8)
        guard case let .message(httpReq) = HTTPFramer.parse(reqBytes) else {
            Issue.record("Expected HTTP request"); return
        }
        let ja4h = try #require(httpReq.ja4h)
        // Method=ge, Ver=11, Cookie=c, Referer=r, Count=03 (Host, User-Agent, Accept-Language), Lang=enus
        #expect(ja4h.hasPrefix("ge11cr03enus_"))
        #expect(ja4h.split(separator: "_").count == 4)

        // SP-23: JA4SSH
        #expect(JA4SSH.mode(of: [36, 72, 36, 72, 100]) == 36)  // tie broken by smaller length
        #expect(
            JA4SSH.fingerprint(
                clientModePacketLength: 36, serverModePacketLength: 72,
                clientPackets: 100, serverPackets: 100,
                clientAckPackets: 50, serverAckPackets: 0) == "c36s72_c100s100_c50s0")

        // SP-24: DHCPv4 & DHCPv6 fingerprints
        let dhcp4 = DHCPv4(
            transactionID: 1,
            options: [
                DHCPOption(code: 53, value: Data([1])),
                DHCPOption(code: 55, value: Data([1, 3, 6, 15, 28, 51, 58, 59])),
                DHCPOption(code: 60, value: Data("MSFT 5.0".utf8)),
            ])
        #expect(dhcp4.parameterRequestList == [1, 3, 6, 15, 28, 51, 58, 59])
        #expect(dhcp4.fingerprint == "1,3,6,15,28,51,58,59")
        #expect(dhcp4.vendorClassIdentifier == "MSFT 5.0")

        let dhcp6 = DHCPv6(
            messageType: 1, transactionID: 0x123456,
            options: [
                DHCPv6Option(code: 1, value: Data([0, 1])),
                DHCPv6Option(code: 6, value: Data([0, 23, 0, 24])),  // DNS servers + domain search
            ])
        #expect(dhcp6.optionRequestList == [23, 24])
        #expect(dhcp6.fingerprint == "1:1,6:23,24")
    }

    @Test("SP-21: X509Certificate.ja4x hashes issuer, subject, and extension OIDs")
    func ja4xFingerprint() throws {
        // Build a minimal valid v3 DER X.509 certificate with 1 extension (basicConstraints 2.5.29.19)
        func tlv(_ tag: UInt8, _ content: Data) -> Data {
            var out = Data([tag])
            if content.count < 128 {
                out.append(UInt8(content.count))
            } else {
                out.append(0x82)
                out.append(UInt8(content.count >> 8))
                out.append(UInt8(content.count & 0xFF))
            }
            out.append(content)
            return out
        }
        let oidCN = tlv(0x06, Data([0x55, 0x04, 0x03]))
        let oidBC = tlv(0x06, Data([0x55, 0x1D, 0x13]))
        let oidSHA256RSA = tlv(0x06, Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]))
        let oidEd25519 = tlv(0x06, Data([0x2B, 0x65, 0x70]))

        let rdnCN = tlv(0x31, tlv(0x30, oidCN + tlv(0x0C, Data("example.com".utf8))))
        let name = tlv(0x30, rdnCN)
        let algID = tlv(0x30, oidSHA256RSA + tlv(0x05, Data()))
        let validity = tlv(0x30, tlv(0x17, Data("250101000000Z".utf8)) + tlv(0x17, Data("300101000000Z".utf8)))
        let spki = tlv(0x30, tlv(0x30, oidEd25519) + tlv(0x03, Data([0x00]) + Data(repeating: 1, count: 32)))
        let bcExt = tlv(0x30, oidBC + tlv(0x04, tlv(0x30, Data())))
        let exts = tlv(0xA3, tlv(0x30, bcExt))

        let tbs = tlv(0x30, tlv(0xA0, tlv(0x02, Data([0x02]))) + tlv(0x02, Data([0x01])) + algID + name + validity + name + spki + exts)
        let certDER = tlv(0x30, tbs + algID + tlv(0x03, Data([0x00, 0x01])))

        let cert = try X509Certificate(der: certDER)
        #expect(cert.extensionOIDs == ["2.5.29.19"])
        let parts = cert.ja4x.split(separator: "_")
        #expect(parts.count == 3)
        #expect(parts[0] == parts[1])  // self-issued -> same issuer & subject OID list
        #expect(parts[2] != "000000000000")
    }

    // MARK: - SP-25..SP-29: Batched Pcap, BorrowedPacketView, PcapNG EPB/IDB/ISB Metadata

    // Keeps the deprecated `withNextBorrowedPacket` covered.
    @Test("SP-25 & SP-29: Batched pcap_dispatch reads and zero-copy BorrowedPacketView decoding")
    @available(*, deprecated, message: "exercises deprecated withNextBorrowedPacket")
    func batchedAndBorrowedPcapReads() async throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-sp25-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tmp) }

        let frame = try serializeLayers([
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
            IPv4(ttl: 64, proto: .udp, sourceAddress: IPv4Address(10, 1, 2, 3), destinationAddress: IPv4Address(10, 1, 2, 4)),
            UDP(sourcePort: 1111, destinationPort: 2222),
            Payload(Data("batch-test".utf8)),
        ])
        let writer = try PcapFileWriter(path: tmp.path, linkType: .ethernet)
        for i in 0..<5 {
            writer.write(CapturedPacket(
                data: frame,
                info: CaptureInfo(timestamp: Date(timeIntervalSince1970: Double(1000 + i)), captureLength: frame.count, originalLength: frame.count),
                linkType: .ethernet))
        }
        writer.close()

        // SP-25: Batched read with maxCount = 2 -> [2, 2, 1]
        let batchReader = try PcapFileReader(url: tmp)
        var batchSizes: [Int] = []
        for try await batch in batchReader.packetBatches(maxCount: 2) {
            batchSizes.append(batch.count)
        }
        #expect(batchSizes == [2, 2, 1])

        // SP-29: BorrowedPacketView + StackDecoder.decode(_:into:)
        let borrowReader = try PcapFileReader(url: tmp)
        let decoder = StackDecoder()
        let firstPort: UInt16? = try await borrowReader.withNextBorrowedPacket { view in
            var stack = DecodedStack()
            decoder.decode(view, into: &stack)
            return stack.udp?.destinationPort ?? 0
        }
        #expect(firstPort == 2222)
    }

    @Test("SP-27 & SP-28: PcapNG EPB interfaceID/comment/direction and IDB/ISB reader metadata")
    func pcapNGMetadataCompleteness() throws {
        // Construct a little-endian pcapng with SHB, IDB (if_name, if_description, if_os),
        // EPB (opt_comment + epb_flags=outbound), and ISB (isb_ifrecv, isb_ifdrop).
        func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
        func u32LE(_ v: UInt32) -> [UInt8] {
            [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]
        }
        func u64LE(_ v: UInt64) -> [UInt8] { u32LE(UInt32(v & 0xFFFF_FFFF)) + u32LE(UInt32(v >> 32)) }
        func opt(_ code: UInt16, _ value: [UInt8]) -> [UInt8] {
            let pad = (4 - value.count % 4) % 4
            return u16LE(code) + u16LE(UInt16(value.count)) + value + Array(repeating: 0, count: pad)
        }
        func block(_ type: UInt32, _ body: [UInt8]) -> [UInt8] {
            let total = UInt32(12 + body.count)
            return u32LE(type) + u32LE(total) + body + u32LE(total)
        }

        let shb = block(0x0A0D_0D0A, u32LE(0x1A2B_3C4D) + u16LE(1) + u16LE(0) + u64LE(0xFFFF_FFFF_FFFF_FFFF))
        let idbBody = u16LE(1) + u16LE(0) + u32LE(65535)
            + opt(2, Array("en0".utf8))
            + opt(3, Array("Primary Ethernet".utf8))
            + opt(12, Array("macOS".utf8))
            + opt(0, [])
        let idb = block(0x0000_0001, idbBody)

        let pktData: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF]
        let epbBody = u32LE(0) + u32LE(0) + u32LE(1_000_000) + u32LE(4) + u32LE(4) + pktData
            + opt(1, Array("suspicious frame".utf8))
            + opt(2, u32LE(0x0000_0002))  // outbound
            + opt(0, [])
        let epb = block(0x0000_0006, epbBody)

        let isbBody = u32LE(0) + u32LE(0) + u32LE(2_000_000)
            + opt(4, u64LE(1234))  // received
            + opt(5, u64LE(5))     // dropped
            + opt(8, u64LE(1229))  // deliveredToUser
            + opt(0, [])
        let isb = block(0x0000_0005, isbBody)

        let reader = try CaptureFileReader(data: Data(shb + idb + epb + isb))
        let pkts = reader.parsedPackets
        #expect(pkts.count == 1)
        #expect(pkts[0].info.interfaceID == 0)
        #expect(pkts[0].info.comment == "suspicious frame")
        #expect(pkts[0].info.direction == .outbound)

        #expect(reader.interfaceDescriptions.count == 1)
        #expect(reader.interfaceDescriptions[0].name == "en0")
        #expect(reader.interfaceDescriptions[0].description == "Primary Ethernet")
        #expect(reader.interfaceDescriptions[0].os == "macOS")

        #expect(reader.interfaceStatistics.count == 1)
        #expect(reader.interfaceStatistics[0].received == 1234)
        #expect(reader.interfaceStatistics[0].dropped == 5)
        #expect(reader.interfaceStatistics[0].deliveredToUser == 1229)
    }

    // MARK: - SP-30..SP-40: Additional Stateless Protocols

    @Test("SP-30: SMTP, FTP (PASV/EPSV), IMAP, and POP3 stateless framers")
    func mailAndFileProtocols() throws {
        // SMTP
        #expect(SMTPFramer.looksLikeSMTPGreeting(Data("220 mail.example.com ESMTP\r\n".utf8)))
        #expect(SMTPFramer.parse(Data("STARTTLS\r\n".utf8))?.isStartTLS == true)
        if case let .reply(code, multiline, text, _) = SMTPFramer.parse(Data("250-STARTTLS\r\n".utf8)) {
            #expect(code == 250 && multiline && text == "STARTTLS")
        } else { Issue.record("Expected SMTP reply") }

        // FTP PASV + EPSV
        let pasv = try #require(FTPFramer.parse(Data("227 Entering Passive Mode (192,0,2,10,195,80).\r\n".utf8)))
        let ep = try #require(pasv.passiveEndpoint)
        #expect(ep.address == IPv4Address(192, 0, 2, 10))
        #expect(ep.port == UInt16(195) * 256 + 80)

        let epsv = try #require(FTPFramer.parse(Data("229 Entering Extended Passive Mode (|||6446|)\r\n".utf8)))
        #expect(epsv.extendedPassivePort == 6446)

        // IMAP
        #expect(IMAPFramer.looksLikeIMAPGreeting(Data("* OK Dovecot ready.\r\n".utf8)))
        let imap = try #require(IMAPFramer.parse(Data("A001 STARTTLS\r\n".utf8)))
        #expect(imap.tag == "A001" && imap.isStartTLS)

        // POP3
        #expect(POP3Framer.looksLikePOP3Greeting(Data("+OK POP3 ready\r\n".utf8)))
        #expect(POP3Framer.parse(Data("STLS\r\n".utf8))?.isSTLS == true)
    }

    @Test("SP-31 & SP-34: SMB2 header/Negotiate/SessionSetup/TreeConnect and standalone NTLM")
    func smb2AndNTLM() throws {
        // Build NTLM Type 3 Authenticate (Unicode flag 0x00000001)
        let domainBytes = "CORP".data(using: .utf16LittleEndian)!
        let userBytes = "alice".data(using: .utf16LittleEndian)!
        let wsBytes = "WKSTN1".data(using: .utf16LittleEndian)!
        var ntlm = Data("NTLMSSP\0".utf8)
        ntlm.append(contentsOf: [3, 0, 0, 0])  // Type 3
        let basePayload = 64
        func secBuf(_ len: Int, _ off: Int) -> [UInt8] {
            [UInt8(len & 0xFF), UInt8(len >> 8), UInt8(len & 0xFF), UInt8(len >> 8),
             UInt8(off & 0xFF), UInt8((off >> 8) & 0xFF), 0, 0]
        }
        let domOff = basePayload
        let usrOff = domOff + domainBytes.count
        let wsOff = usrOff + userBytes.count
        ntlm.append(contentsOf: secBuf(0, basePayload))  // LM
        ntlm.append(contentsOf: secBuf(0, basePayload))  // NT
        ntlm.append(contentsOf: secBuf(domainBytes.count, domOff))
        ntlm.append(contentsOf: secBuf(userBytes.count, usrOff))
        ntlm.append(contentsOf: secBuf(wsBytes.count, wsOff))
        ntlm.append(contentsOf: secBuf(0, basePayload))  // SessionKey
        ntlm.append(contentsOf: [0x01, 0x00, 0x00, 0x00])  // flags: UNICODE
        ntlm.append(domainBytes)
        ntlm.append(userBytes)
        ntlm.append(wsBytes)

        guard case let .authenticate(dom, usr, ws, _, _, _) = NTLMMessage.parse(ntlm) else {
            Issue.record("Expected NTLM Type 3"); return
        }
        #expect(dom == "CORP" && usr == "alice" && ws == "WKSTN1")

        // Embed NTLM inside an SMB2 SESSION_SETUP request with 4-byte NetBIOS header
        var smb = Data([0xFE, 0x53, 0x4D, 0x42])  // magic
        smb.append(contentsOf: [64, 0])  // structSize=64
        smb.append(contentsOf: [1, 0])   // creditCharge
        smb.append(contentsOf: [0, 0, 0, 0])  // status
        smb.append(contentsOf: [1, 0])   // command = SESSION_SETUP (1)
        smb.append(contentsOf: [1, 0])   // credits
        smb.append(contentsOf: [0, 0, 0, 0])  // flags (request)
        smb.append(contentsOf: [0, 0, 0, 0])  // nextCommand
        smb.append(contentsOf: [7, 0, 0, 0, 0, 0, 0, 0])  // messageID=7
        smb.append(contentsOf: [0, 0, 0, 0])  // reserved
        smb.append(contentsOf: [0, 0, 0, 0])  // treeID
        smb.append(contentsOf: [0x11, 0, 0, 0, 0, 0, 0, 0])  // sessionID=0x11
        smb.append(Data(repeating: 0, count: 16))  // signature
        // SESSION_SETUP request body: 24 bytes fixed + security buffer at offset 88
        var body = Data([25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        body.append(contentsOf: [88, 0, UInt8(ntlm.count & 0xFF), UInt8(ntlm.count >> 8)])
        body.append(Data(repeating: 0, count: 8))  // previousSessionId
        smb.append(body)
        smb.append(ntlm)

        let netbios = Data([0x00, 0x00, UInt8(smb.count >> 8), UInt8(smb.count & 0xFF)]) + smb
        #expect(SMB2Message.looksLikeSMB2(netbios))
        let parsedSMB = try #require(SMB2Message.parse(netbios))
        #expect(parsedSMB.command == .sessionSetup)
        #expect(parsedSMB.messageID == 7)
        if case let .sessionSetup(_, embeddedNTLM) = parsedSMB.body {
            #expect(embeddedNTLM == NTLMMessage.parse(ntlm))
        } else {
            Issue.record("Expected sessionSetup body")
        }
    }

    @Test("SP-32 & SP-33: Kerberos v5 AS-REQ and LDAP v3 StartTLS / BindRequest")
    func kerberosAndLDAP() throws {
        func tlv(_ tag: UInt8, _ content: Data) -> Data {
            Data([tag, UInt8(content.count)]) + content
        }
        // Build Kerberos AS-REQ ([APPLICATION 10] SEQUENCE { pvno[1]=5, msg-type[2]=10, req-body[4] })
        let cname = tlv(0xA1, tlv(0x30, tlv(0xA0, tlv(0x02, Data([1]))) + tlv(0xA1, tlv(0x30, tlv(0x1B, Data("jdoe".utf8))))))
        let realm = tlv(0xA2, tlv(0x1B, Data("CORP.LOCAL".utf8)))
        let sname = tlv(0xA3, tlv(0x30, tlv(0xA0, tlv(0x02, Data([2]))) + tlv(0xA1, tlv(0x30, tlv(0x1B, Data("krbtgt".utf8)) + tlv(0x1B, Data("CORP.LOCAL".utf8))))))
        let etypes = tlv(0xA8, tlv(0x30, tlv(0x02, Data([18])) + tlv(0x02, Data([17]))))
        let reqBody = tlv(0xA4, tlv(0x30, cname + realm + sname + etypes))
        let asReq = tlv(0x6A, tlv(0x30, tlv(0xA1, tlv(0x02, Data([5]))) + tlv(0xA2, tlv(0x02, Data([10]))) + reqBody))

        let krb = try #require(KerberosMessage.parse(asReq))
        #expect(krb.version == 5)
        #expect(krb.messageType == .asReq)
        #expect(krb.realm == "CORP.LOCAL")
        #expect(krb.clientName == "jdoe")
        #expect(krb.serviceName == "krbtgt/CORP.LOCAL")
        #expect(krb.encryptionTypes == [18, 17])

        // LDAP StartTLS ExtendedRequest: SEQUENCE { messageID=1, [APPLICATION 23] { [0] "1.3.6.1.4.1.1466.20037" } }
        let startTLS = tlv(
            0x30,
            tlv(0x02, Data([1])) + tlv(0x77, tlv(0x80, Data(LDAPMessage.startTLSOID.utf8))))
        let ldap = try #require(LDAPMessage.parse(startTLS))
        #expect(ldap.messageID == 1)
        #expect(ldap.isStartTLS)
    }

    @Test("SP-35, SP-36, SP-37: PostgreSQL, MySQL, and Redis RESP2/RESP3 parsers")
    func databaseProtocols() throws {
        // SP-35: PostgreSQL SSLRequest + Startup + Query
        #expect(PostgreSQLFramer.parseStartup(Data([0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F])) == .sslRequest(consumed: 8))
        let pgParams = Data("user\0postgres\0database\0prod\0\0".utf8)
        let pgLen = 8 + pgParams.count
        var pgStartup = Data([0, 0, 0, UInt8(pgLen), 0, 3, 0, 0])
        pgStartup.append(pgParams)
        if case let .startup(maj, min, params, _) = PostgreSQLFramer.parseStartup(pgStartup) {
            #expect(maj == 3 && min == 0 && params["user"] == "postgres" && params["database"] == "prod")
        } else { Issue.record("Expected PG startup") }

        let sql = Data("SELECT 1\0".utf8)
        let pgQ = Data([UInt8(ascii: "Q"), 0, 0, 0, UInt8(4 + sql.count)]) + sql
        #expect(PostgreSQLFramer.parseMessage(pgQ) == .query(sql: "SELECT 1", consumed: 5 + sql.count))

        // SP-36: MySQL COM_QUERY & InitialHandshake
        let qPayload = Data([0x03]) + Data("SHOW TABLES".utf8)
        let myPkt = try #require(MySQLPacket.parse(Data([UInt8(qPayload.count), 0, 0, 0]) + qPayload))
        #expect(myPkt.comQuerySQL == "SHOW TABLES")

        // SP-37: Redis RESP2/RESP3
        let cmd = Data("*2\r\n$3\r\nGET\r\n$5\r\nmykey\r\n".utf8)
        guard case let .value(val, consumed) = RESPFramer.parse(cmd) else {
            Issue.record("Expected RESP value"); return
        }
        #expect(consumed == cmd.count)
        #expect(val.commandArguments == ["GET", "mykey"])
        #expect(RESPFramer.parse(Data("#t\r\n".utf8)) == .value(.boolean(true), consumed: 4))
        #expect(RESPFramer.parse(Data("_\r\n".utf8)) == .value(.null, consumed: 3))
    }

    @Test("SP-38, SP-39, SP-40: OSPFv3, NDP Redirect/RDNSS/DNSSL/RouteInfo, and LLDP typed TLVs")
    func ospfv3NDPAndLLDP() throws {
        // SP-38: OSPFv3 Hello (version=3, type=1, len=40, routerID=2.2.2.2, area=0.0.0.0, cksum=0, instanceID=5, 0)
        let ospf3 = Data([
            3, 1, 0, 40,
            2, 2, 2, 2,
            0, 0, 0, 0,
            0, 0, 5, 0,
            // Hello body: interfaceID=10, priority=1, options24=0x000013, helloInt=10, deadInt=40, DR=1.1.1.1, BDR=0.0.0.0, neighbor=3.3.3.3
            0, 0, 0, 10,
            1, 0x00, 0x00, 0x13,
            0, 10, 0, 40,
            1, 1, 1, 1,
            0, 0, 0, 0,
            3, 3, 3, 3,
        ])
        let ospfLayer = try #require(try OSPFDecoder().decode(ospf3).layer as? OSPF)
        #expect(ospfLayer.version == 3)
        #expect(ospfLayer.instanceID == 5)
        #expect(ospfLayer.helloV3?.interfaceID == 10)
        #expect(ospfLayer.helloV3?.helloInterval == 10)
        #expect(ospfLayer.helloV3?.routerDeadInterval == 40)
        #expect(ospfLayer.helloV3?.neighbors == [IPv4Address(3, 3, 3, 3)])

        // SP-39: NDP RDNSS (25), DNSSL (31), RouteInfo (24), and Redirect (137)
        let dnsServer = try #require(IPv6Address(string: "2001:4860:4860::8888"))
        let rdnssOpt = Data([25, 3, 0, 0, 0, 0, 0x0E, 0x10]) + Data(dnsServer.bytes)
        let dnsslOpt = Data([31, 3, 0, 0, 0, 0, 0x0E, 0x10, 7]) + Data("example".utf8) + Data([3]) + Data("com".utf8) + Data([0, 0, 0, 0])
        let routeOpt = Data([24, 2, 64, 0x08, 0, 0, 0x07, 0x08, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1])
        let raPayload = Data([64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0]) + rdnssOpt + dnsslOpt + routeOpt
        let raICMP = ICMPv6(type: 134, code: 0, payload: raPayload)
        let ra = try #require(raICMP.routerAdvertisement)
        #expect(ra.rdnss.first?.servers == [dnsServer])
        #expect(ra.dnssl.first?.domains == ["example.com"])
        #expect(ra.routes.first?.preference == 1)
        #expect(ra.routes.first?.prefixLength == 64)

        let targetV6 = try #require(IPv6Address(string: "fe80::1"))
        let dstV6 = try #require(IPv6Address(string: "2001:db8::99"))
        let redirPayload = Data([0, 0, 0, 0]) + Data(targetV6.bytes) + Data(dstV6.bytes)
            + Data([2, 1, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        let redir = try #require(ICMPv6(type: 137, code: 0, payload: redirPayload).redirect)
        #expect(redir.targetAddress == targetV6)
        #expect(redir.destinationAddress == dstV6)
        #expect(redir.targetLinkLayerAddress == MACAddress(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF))

        // SP-40: LLDP typed TLVs (System Capabilities, Management Address, Org-Specific)
        func lldpTLV(_ type: UInt8, _ val: [UInt8]) -> Data {
            let hdr = (UInt16(type) << 9) | UInt16(val.count)
            return Data([UInt8(hdr >> 8), UInt8(hdr & 0xFF)]) + Data(val)
        }
        let lldpBytes =
            lldpTLV(1, [4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55])  // Chassis MAC
            + lldpTLV(2, [5] + Array("eth0".utf8))                // Port name
            + lldpTLV(3, [0, 120])                                // TTL 120
            + lldpTLV(7, [0x00, 0x14, 0x00, 0x04])                // Supported: Bridge+Router, Enabled: Bridge
            + lldpTLV(8, [5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 7, 0])   // Mgmt IPv4 10.0.0.1, ifIndex=7
            + lldpTLV(127, [0x00, 0x80, 0xC2, 0x01, 0x00, 0x64])  // IEEE 802.1 PVID=100
            + lldpTLV(0, [])
        let lldp = try #require(try LLDPDecoder().decode(lldpBytes).layer as? LLDP)
        #expect(lldp.chassisIDSubtype == 4)
        #expect(lldp.systemCapabilities?.supportedNames == ["Bridge", "Router"])
        #expect(lldp.systemCapabilities?.enabledNames == ["Bridge"])
        #expect(lldp.managementAddresses.first?.ipv4Address == IPv4Address(10, 0, 0, 1))
        #expect(lldp.managementAddresses.first?.interfaceNumber == 7)
        #expect(lldp.organizationTLVs.first?.oui == 0x0080C2)
        #expect(lldp.typedTLVs.count == 6)
    }

    // MARK: - Adversarial Fuzzing Over All New Decoders

    @Test("Deterministic fuzzing across DTLS, HTTP2/HPACK, HTTPChunk, SSH, SMB2/NTLM, Kerberos, LDAP, PG/MySQL/RESP, OSPFv3, LLDP never traps")
    func fuzzNewParsers() {
        var rng: UInt64 = 0x9E37_79B9_7F4A_7C15
        func nextByte() -> UInt8 {
            rng ^= rng << 13
            rng ^= rng >> 7
            rng ^= rng << 17
            return UInt8(truncatingIfNeeded: rng)
        }
        for i in 0..<250 {
            let len = i % 96
            var bytes = [UInt8](repeating: 0, count: len)
            for j in 0..<len { bytes[j] = nextByte() }
            let data = Data(bytes)

            _ = try? DTLSDecoder().decode(data)
            _ = try? QUICDecoder().decode(data)
            _ = QUICDecoder.decryptServerInitial(packet: data, clientDCID: data.prefix(8), version: 1)
            _ = TLSClientHello.parse(data)
            _ = TLSServerHello.parse(data)
            _ = HTTPChunkFramer.parseChunk(data)
            _ = HTTP2Framer.parseFrame(data)
            var hpackTable = HPACKDynamicTable()
            _ = try? HPACKDecoder.decode(data, dynamicTable: &hpackTable)
            _ = SSHBinaryPacket.parse(data)
            _ = SSHKEXDHReply.parsePayload(data)
            _ = try? LinuxSLL2Decoder().decode(data)
            _ = SMTPFramer.parse(data)
            _ = FTPFramer.parse(data)
            _ = IMAPFramer.parse(data)
            _ = POP3Framer.parse(data)
            _ = NTLMMessage.parse(data)
            _ = SMB2Message.parse(data)
            _ = KerberosMessage.parse(data)
            _ = LDAPMessage.parse(data)
            _ = PostgreSQLFramer.parseStartup(data)
            _ = PostgreSQLFramer.parseMessage(data)
            if let mp = MySQLPacket.parse(data) {
                _ = mp.parseInitialHandshake()
                _ = mp.parseHandshakeResponse()
                _ = mp.comQuerySQL
            }
            _ = RESPFramer.parse(data)
            _ = try? OSPFDecoder().decode(data)
            _ = try? LLDPDecoder().decode(data)
            _ = ICMPv6(type: 137, code: 0, payload: data).redirect
            _ = ICMPv6(type: 134, code: 0, payload: data).routerAdvertisement
        }
    }
}
