import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("TLS handshake messages")
struct TLSHandshakeTests {
    @Test("Every message of the RFC 8448 connection")
    func rfc8448() throws {
        var session = TLSSessionDecryptor(keyLog: .parse(
            """
            CLIENT_HANDSHAKE_TRAFFIC_SECRET \(RFC8448.clientRandom) \(RFC8448.clientHandshake)
            SERVER_HANDSHAKE_TRAFFIC_SECRET \(RFC8448.clientRandom) \(RFC8448.serverHandshake)
            CLIENT_TRAFFIC_SECRET_0 \(RFC8448.clientRandom) \(RFC8448.clientTraffic)
            SERVER_TRAFFIC_SECRET_0 \(RFC8448.clientRandom) \(RFC8448.serverTraffic)
            """))
        var readers = [false: TLSHandshakeReader(version: 0x0304), true: TLSHandshakeReader()]
        var messages = [TLSHandshakeMessage]()
        for (fromServer, hex) in RFC8448.records {
            let received = session.receive(TLSRecord.parse(hexBytes(hex))!, fromServer: fromServer)
            let content = try #require(received)
            guard content.contentType == 22 else { continue }
            // Messages may arrive in any pieces.
            messages += readers[fromServer]!.receive(content.bytes.prefix(3))
            messages += readers[fromServer]!.receive(content.bytes.dropFirst(3))
        }
        #expect(messages.count == 8)
        guard case .clientHello(let offer) = messages[0], case .serverHello(let answer) = messages[1],
            case .encryptedExtensions(let extensions) = messages[2], case .certificate(_, let chain) = messages[3],
            case .certificateVerify(let scheme, let signature) = messages[4], case .finished(let proof) = messages[5]
        else { throw DecodingError.malformed("order of messages") }
        #expect(offer.cipherSuites == [0x1301, 0x1303, 0x1302] && offer[0]?.content == .serverName("server"))
        #expect(offer.extensions.compactMap(\.name).count == offer.extensions.count)
        #expect(answer.chosenVersion == 0x0304 && !answer.isRetryRequest)
        guard case .keyShares(let shares)? = answer[51]?.content else { throw DecodingError.malformed("no share") }
        #expect(shares.map(\.group) == [29] && shares[0].key.count == 32)
        #expect(extensions.map(\.type) == [10, 28, 0] && extensions[1].content == .recordSizeLimit(16385))
        #expect(chain.count == 1 && chain[0].certificate?.publicKeyBits == 1024)
        #expect(scheme == 0x0804 && signature.count == 128 && proof.count == 32)
        let tickets = messages.compactMap { if case .newSessionTicket(let ticket) = $0 { ticket } else { nil } }
        #expect(tickets.map(\.lifetime) == [30] && tickets[0].extensions.first?.content == .earlyDataLimit(1024))
        #expect(readers[true]!.pendingBytes == 0)
    }

    @Test("Messages of TLS 1.2")
    func older() throws {
        var reader = TLSHandshakeReader(version: 0x0303, cipherSuite: 0xC02F)
        let share = hexBytes("0c000010 03 001d 04 01020304 0401 0004 05060708")
        let messages = reader.receive(share + hexBytes("00000000 0e000000 04000008 00000e10 0002 aabb"))
        guard case .serverKeyExchange(let exchange) = messages.first else { throw DecodingError.malformed("no exchange") }
        guard case .ellipticCurve(let group, let point) = exchange.parameters else { throw DecodingError.malformed("no curve") }
        #expect(group == 29 && point == Data([1, 2, 3, 4]))
        #expect(messages[1] == .helloRequest && messages[2] == .serverHelloDone)
        guard case .newSessionTicket(let ticket) = messages[3] else { throw DecodingError.malformed("no ticket") }
        #expect(ticket.lifetime == 3600 && ticket.ticket == Data([0xAA, 0xBB]) && ticket.ageMask == nil)
        let broken = reader.receive(hexBytes("0c000001 03"))
        #expect(broken == [.other(type: 12, Data([3]))])
    }

    @Test("Records in CCM, sealed by the Python cryptography package")
    func ccm() throws {
        for (suite, hex) in [
            (0x1304, "170303001cd499db9f41cb1ab782877e5a69ce5904e84fa412c15a2a4b3c2b8448"),
            (0x1305, "1703030014d499db9f41cb1ab782877e5ab1c3d40b4b0f3b52"),
        ] as [(UInt16, String)] {
            let keys = try #require(TLS13TrafficKeys(trafficSecret: Data(0..<32), cipherSuite: suite))
            let record = try #require(TLSRecord.parse(hexBytes(hex)))
            #expect(keys.decryptRecord(record, sequenceNumber: 3)?.plaintext == Data("hello ccm".utf8))
            #expect(keys.decryptRecord(record, sequenceNumber: 4) == nil)
        }
    }
}
