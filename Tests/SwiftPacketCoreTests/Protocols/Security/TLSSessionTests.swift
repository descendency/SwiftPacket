import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("TLS session decryption")
struct TLSSessionTests {
    @Test("The connection of RFC 8448 opens from its first to its last record")
    func rfc8448() throws {
        let keyLog = SSLKeyLog.parse(
            """
            CLIENT_HANDSHAKE_TRAFFIC_SECRET \(RFC8448.clientRandom) \(RFC8448.clientHandshake)
            SERVER_HANDSHAKE_TRAFFIC_SECRET \(RFC8448.clientRandom) \(RFC8448.serverHandshake)
            CLIENT_TRAFFIC_SECRET_0 \(RFC8448.clientRandom) \(RFC8448.clientTraffic)
            SERVER_TRAFFIC_SECRET_0 \(RFC8448.clientRandom) \(RFC8448.serverTraffic)
            """)
        var session = TLSSessionDecryptor(keyLog: keyLog)
        var types: [UInt8] = []
        var application: [Bool: Data] = [:]
        for (fromServer, hex) in RFC8448.records {
            let bytes = hexBytes(hex)
            let record = try #require(TLSRecord.parse(bytes))
            #expect(record.wireLength == bytes.count)
            let received = session.receive(record, fromServer: fromServer)
            let content = try #require(received)
            types.append(content.contentType)
            if content.contentType == 23 { application[fromServer] = content.bytes }
        }
        #expect(types == [22, 22, 22, 22, 22, 23, 23, 21, 21])
        #expect(session.version == 0x0304)
        #expect(application[false] == Data(0..<50))
        #expect(application[true] == Data(0..<50))
    }

    @Test("Without secrets only the clear records open")
    func noSecrets() throws {
        var session = TLSSessionDecryptor(keyLog: SSLKeyLog(entries: []))
        let contents = RFC8448.records.map { side, hex in
            session.receive(TLSRecord.parse(hexBytes(hex))!, fromServer: side).map(\.wasEncrypted)
        }
        #expect(contents.prefix(2) == [false, false])
        #expect(contents.dropFirst(2).allSatisfy { $0 == nil })  // sealed
    }

    @Test("Every TLS 1.2 suite with AES-GCM or ChaCha20 has its cipher")
    func suites() {
        var counts = [0, 0, 0]
        for suite in UInt16(0x0001)...0xFFFE where suite >> 8 != 0x13 {
            let name = TLS.cipherSuiteName(for: suite)
            guard name.contains("_WITH_"), !name.contains("ARIA"), !name.contains("CAMELLIA") else { continue }
            let wanted: TLS12AEAD? =
                name.contains("AES_128_GCM") ? .aes128GCM(useSHA384: false)
                : name.contains("AES_256_GCM") ? .aes256GCM(useSHA384: true)
                : name.contains("CHACHA20_POLY1305") ? .chacha20Poly1305 : nil
            #expect(TLS12AEAD(cipherSuite: suite) == wanted, "\(name)")
            switch wanted {
            case .aes128GCM: counts[0] += 1
            case .aes256GCM: counts[1] += 1
            case .chacha20Poly1305: counts[2] += 1
            case nil: break
            }
        }
        #expect(counts.allSatisfy { $0 > 2 }, "\(counts)")
    }

    @Test("A record parses only when it is whole")
    func recordParsing() {
        #expect(TLSRecord.parse(hexBytes("15 0303 0002 01")) == nil)
        #expect(TLSRecord.parse(hexBytes("15 0303 0002 0100 17"))?.fragment == Data([1, 0]))
        #expect(TLSRecord.parse(hexBytes("55 0303 0002 0100")) == nil)
    }
}
