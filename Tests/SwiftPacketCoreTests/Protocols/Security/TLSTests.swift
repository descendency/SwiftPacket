import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("TLS — records, hellos, certificates, JA3")
struct TLSTests: TLSHelloBuilding {

    // MARK: - ClientHello

    @Test("ClientHello parses SNI, ALPN, ciphers, and computes JA3")
    func clientHello() throws {
        let data = Data(TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody())))
        let tls = try TLSDecoder.parse(data)

        #expect(tls.records.count == 1)
        #expect(tls.records.first?.isHandshake == true)
        #expect(!tls.isTruncated)

        let hello = try #require(tls.clientHello)
        #expect(hello.serverName == "example.com")
        #expect(tls.serverName == "example.com")
        #expect(hello.alpnProtocols == ["h2", "http/1.1"])
        #expect(hello.cipherSuites == [0x1301, 0x1302, 0xC02F, 0x0A0A])
        #expect(hello.supportedGroups == [0x001D, 0x0017, 0x1A1A])
        #expect(hello.supportedVersions == [0x0304, 0x0303])
        #expect(hello.signatureAlgorithms == [0x0403, 0x0804])

        // GREASE (0x0A0A cipher, 0x1A1A group) is excluded from JA3.
        #expect(hello.ja3String == "771,4865-4866-49199,0-10-11-16-43-13,29-23,0")
        #expect(hello.ja3 == "71951104ba98b6430c7a17fb1cb2cb77")
    }

    // MARK: - Server flight

    @Test("ServerHello and Certificate in one flight: JA3S and parsed X.509")
    func serverFlight() throws {
        let flight =
            TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 2, TLSFixtures.serverHelloBody()))
            + TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 11, TLSFixtures.certificateBody()))
        let tls = try TLSDecoder.parse(Data(flight))

        #expect(tls.records.count == 2)
        let hello = try #require(tls.serverHello)
        #expect(hello.cipherSuite == 0xC02F)
        #expect(hello.alpnProtocol == "h2")
        #expect(hello.negotiatedVersion == 0x0303)
        #expect(hello.ja3sString == "771,49199,16")
        #expect(hello.ja3s == "896415616b22361262d7a961b6325cfd")

        // The certificate chain is exposed raw and parsed.
        #expect(tls.certificateDERs.count == 1)
        let cert = try #require(tls.certificates.first)
        #expect(cert.subject.commonName == "test.swiftpacket.example")
        #expect(cert.publicKeyBits == 2048)
    }

    @Test("a handshake message spanning two records is reassembled")
    func spanningRecords() throws {
        let message = TLSFixtures.handshake(type: 11, TLSFixtures.certificateBody())
        let half = message.count / 2
        let bytes = TLSFixtures.record(type: 22, Array(message[..<half]))
            + TLSFixtures.record(type: 22, Array(message[half...]))
        let tls = try TLSDecoder.parse(Data(bytes))

        #expect(tls.records.count == 2)
        #expect(tls.certificates.first?.subject.commonName == "test.swiftpacket.example")
    }

    @Test("truncation is reported, parsed prefix retained")
    func truncation() throws {
        let full = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 2, TLSFixtures.serverHelloBody()))
            + TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 11, TLSFixtures.certificateBody()))
        // Cut mid-way through the certificate record.
        let cut = full.count - 200
        let tls = try TLSDecoder.parse(Data(full[..<cut]))

        #expect(tls.isTruncated)
        #expect(tls.serverHello != nil)  // the complete message survived
        #expect(tls.certificates.isEmpty)  // the truncated one did not
    }

    // MARK: - Wiring

    @Test("a TCP payload that looks like TLS decodes as a TLS layer")
    func endToEnd() {
        let hello = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody()))

        var tcp: [UInt8] = []
        tcp += [0xC0, 0x00, 0x01, 0xBB]  // 49152 -> 443
        tcp += [0, 0, 0, 1, 0, 0, 0, 0]
        tcp += [0x50, 0x18, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]
        tcp += hello

        let total = 20 + tcp.count
        var ip: [UInt8] = [0x45, 0x00] + TLSFixtures.u16(UInt16(total))
        ip += [0x00, 0x00, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00]
        ip += [0xC0, 0x00, 0x02, 0x01, 0xC0, 0x00, 0x02, 0x02]

        let packet = Packet.decode(
            Data(ProtocolFixtures.ethernetHeader + ip + tcp), startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | IPv4 | TCP | TLS")
        #expect(packet.layer(TLS.self)?.serverName == "example.com")
    }

    @Test("non-TLS TCP payloads stay opaque")
    func nonTLSPayload() throws {
        let result = try TCPDecoder().decode(
            Data([
                0x00, 0x50, 0x1F, 0x90, 0, 0, 0, 1, 0, 0, 0, 2,
                0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0,
            ] + Array("GET / HTTP/1.1\r\n".utf8)))
        // Built-in decoders return a routing request; resolve it against the
        // standard tables (what the decode drivers do).
        if case let .next(type, _) = result.next.resolved() {
            #expect(type == .payload)
        } else {
            Issue.record("expected a next layer")
        }
    }

    @Test("application-data records parse without handshake content")
    func applicationData() throws {
        let bytes = TLSFixtures.record(type: 23, [0xDE, 0xAD, 0xBE, 0xEF])
        let tls = try TLSDecoder.parse(Data(bytes))
        #expect(tls.records.first?.isApplicationData == true)
        #expect(tls.clientHello == nil && tls.serverHello == nil)
        #expect(tls.certificates.isEmpty)
    }

    @Test("GREASE detection matches RFC 8701's sixteen values")
    func grease() {
        let greaseValues = stride(from: 0x0A0A, through: 0xFAFA, by: 0x1010).map { UInt16($0) }
        for value in greaseValues { #expect(isGREASE(value)) }
        for value: UInt16 in [0x1301, 0x0A1A, 0x1A0A, 0x000A, 0x0A00] {
            #expect(!isGREASE(value))
        }
    }

    @Test("a genuine openssl s_client ClientHello parses with a verified JA3")
    func realClientHello() throws {
        // Captured from `openssl s_client -servername real.swiftpacket.example
        // -alpn h2,http/1.1` (LibreSSL). The JA3 below was computed by an
        // independent implementation.
        let bytes = Data(base64Encoded: """
            FgMBAU0BAAFJAwPQYG19S4H7/opXDqYiiWJr97UhorrHmnNRSs8IM8rZ4yCYD+R/c2loPEjEswihbCk1ncV9N8HcFqfdPlIy\
            Gp/wTwBiEwMTAhMBzKnMqMyqwDDALMAowCTAFMAKAJ8AawA5/4UAxACIAIEAnQA9ADUAwACEwC/AK8AnwCPAE8AJAJ4AZwAz\
            AL4ARQCcADwALwC6AEHAEcAHAAUABMASwAgAFgAKAP8BAACeACsACQgDBAMDAwIDAQAzACYAJAAdACDbNrht22VgcqVWyhQA\
            HHSm7U2wIA8EnpJFCpd6PyZYDgAAAB0AGwAAGHJlYWwuc3dpZnRwYWNrZXQuZXhhbXBsZQALAAIBAAAKAAoACAAdABcAGAAZ\
            ACMAAAANABgAFggGBgEGAwgFBQEFAwgEBAEEAwIBAgMAEAAOAAwCaDIIaHR0cC8xLjE=
            """)!

        let tls = try TLSDecoder.parse(bytes)
        let hello = try #require(tls.clientHello)
        #expect(hello.serverName == "real.swiftpacket.example")
        #expect(hello.alpnProtocols == ["h2", "http/1.1"])
        #expect(hello.supportedVersions == [0x0304, 0x0303, 0x0302, 0x0301])
        #expect(hello.ja3 == "0dcde0fb73b656fd510af1874f13fb8b")
    }

    @Test("random bytes never trap the TLS decoder")
    func fuzz() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<500 {
            let count = Int.random(in: 0...300, using: &generator)
            var bytes = [UInt8](repeating: 0, count: count)
            for index in bytes.indices {
                bytes[index] = UInt8.random(in: .min ... .max, using: &generator)
            }
            _ = try? TLSDecoder.parse(Data(bytes))
        }
    }

    @Test("SP-05 & SP-06: Public TLSClientHello.parse/TLSServerHello.parse and standalone TLSCipherSuite/TLSVersion")
    func publicTLSParsersAndNames() throws {
        let ch = try #require(TLSClientHello.parse(Self.buildTLSClientHelloBody(sni: "api.test", alpn: "h2")))
        #expect(ch.serverName == "api.test")
        #expect(ch.alpnProtocols == ["h2"])

        let sh = try #require(TLSServerHello.parse(Self.buildTLSServerHelloBody(cipher: 0x1302)))
        #expect(sh.cipherSuite == 0x1302)
        #expect(TLSCipherSuite.name(for: 0x0005) == "TLS_RSA_WITH_RC4_128_SHA")
        #expect(TLSCipherSuite.name(for: 0x000A) == "TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        #expect(TLSCipherSuite.name(for: 0x00A8) == "TLS_PSK_WITH_AES_128_GCM_SHA256")
        #expect(TLSCipherSuite.name(for: 0x1301) == "TLS_AES_128_GCM_SHA256")
        #expect(TLSCipherSuite.name(for: 0x1302) == "TLS_AES_256_GCM_SHA384")
        #expect(TLSCipherSuite.name(for: 0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        #expect(TLSVersion.name(for: 0x0304) == "TLS 1.3")
        #expect(TLSVersion.name(for: 0xFEFD) == "DTLS 1.2")
    }

    @Test("an encrypted Finished after ChangeCipherSpec is not a truncated message")
    func encryptedFinished() throws {
        let keyExchange = TLSFixtures.handshake(type: 16, [UInt8](repeating: 4, count: 66))
        let changeCipherSpec = TLSFixtures.record(type: 20, [1])
        let finished = TLSFixtures.record(type: 22, [UInt8](repeating: 0x9C, count: 40))
        let flight = TLSFixtures.record(type: 22, keyExchange) + changeCipherSpec + finished
        let tls = try TLSDecoder.parse(Data(flight))
        #expect(tls.records.count == 3)
        #expect(!tls.isTruncated)

        // A cut-off record still counts, and so does a message that the
        // ChangeCipherSpec interrupts.
        #expect(try TLSDecoder.parse(Data(flight.dropLast())).isTruncated)
        let interrupted = TLSFixtures.record(type: 22, Array(keyExchange.dropLast(9)))
        #expect(try TLSDecoder.parse(Data(interrupted + changeCipherSpec + finished)).isTruncated)
    }

    @Test("a plaintext ServerHello after HelloRetryRequest and ChangeCipherSpec is parsed")
    func serverHelloAfterChangeCipherSpec() throws {
        var retry = [UInt8](Self.buildTLSServerHelloBody())
        retry.replaceSubrange(2..<34, with: TLSServerHello.helloRetryRequestRandom)
        let hello = [UInt8](Self.buildTLSServerHelloBody(cipher: 0x1302))
        let flight =
            TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 2, retry))
            + TLSFixtures.record(type: 20, [1])
            + TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 2, hello))
        let tls = try TLSDecoder.parse(Data(flight))
        #expect(tls.serverHello?.isHelloRetryRequest == false)
        #expect(tls.serverHello?.cipherSuite == 0x1302)
        #expect(!tls.isTruncated)
    }

    @Test("consumedBytes stops at the last record, before bytes that are not one")
    func consumedBytesBeforeGarbage() throws {
        let alert = TLSFixtures.record(type: 21, [1, 0])
        let tls = try TLSDecoder.parse(Data(alert + Array("GET / HTTP/1.1".utf8)))
        #expect(tls.records.count == 1)
        #expect(tls.consumedBytes == alert.count)
        #expect(tls.layerContents == Data(alert))
        #expect(tls.isTruncated)
    }
}
