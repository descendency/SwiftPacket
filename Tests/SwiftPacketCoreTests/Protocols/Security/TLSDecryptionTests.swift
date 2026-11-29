import Foundation
import Testing

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@testable import SwiftPacketCore

@Suite("Offline TLS decryption (SSLKEYLOG)")
struct TLSDecryptionTests {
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
}
