import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("QUIC connections")
struct QUICConnectionTests {
    private func check(
        _ keyLog: String, _ parts: [(fromServer: Bool, base64: String)], version: UInt32, suite: UInt16, first: String
    ) throws {
        var connection = QUICConnection(keyLog: .parse(keyLog))
        var web = HTTP3Connection()
        var packets = [QUICPacket]()
        var requests = [String](), answers = [String]()
        var bodies: [UInt64: Data] = [:]
        for (fromServer, text) in parts {
            let datagram = Data(base64Encoded: text, options: .ignoreUnknownCharacters)!
            for packet in connection.receive(datagram, fromServer: fromServer) {
                packets.append(packet)
                for part in packet.streams {
                    for event in web.receive(part.bytes, streamID: part.streamID, fromServer: fromServer, isFinal: part.isFinal) {
                        switch event.content {
                        case .frame(.headers(let section)):
                            if fromServer {
                                answers.append(section[":status"]! + section["x-server"]!)
                            } else {
                                requests.append(section[":path"]! + section["x-token"]!)
                            }
                        case .data(let bytes): bodies[event.streamID, default: Data()] += bytes
                        default: break
                        }
                    }
                }
            }
        }
        let unread = packets.filter { !$0.isOpened || !$0.unreadFrames.isEmpty }
        #expect(unread.map { "\($0.kind) \($0.fromServer) \($0.unreadFrames)" } == [])
        #expect(connection.version == version && connection.cipherSuite == suite && connection.applicationProtocol == "h3")
        #expect(requests == ["/firstfixture", "/secondfixture"] && answers == ["200aioquic", "200aioquic"])
        #expect(bodies == [0: Data(first.utf8), 4: Data("again".utf8)] && web.brokenStreams.isEmpty)
        #expect(connection.keyUpdateCounts == [1, 1])
        let messages = packets.flatMap(\.handshakeMessages)
        #expect(messages.contains { if case .certificate(_, let list) = $0 { list[0].certificate?.subject.commonName == "example.test" } else { false } })
        let frames = packets.flatMap(\.frames)
        #expect(frames.contains(.handshakeDone))
        #expect(frames.last == .applicationClose(error: 0x100, reason: "done"))
        let datagrams = try frames.compactMap { if case .datagram(let bytes) = $0 { try HTTP3Datagram.parse(bytes) } else { nil } }
        #expect(datagrams.map(\.streamID) == [4] && datagrams[0].proxiedPacket == Data("datagram".utf8))
    }

    @Test("A connection with version 1 and AES")
    func version1() throws {
        try check(
            QUICVersion1Fixture.keyLog, QUICVersion1Fixture.parts, version: 1, suite: 0x1301,
            first: String(repeating: "hello ", count: 300))
    }

    @Test("A connection with version 2 and ChaCha20")
    func version2() throws {
        try check(
            QUICVersion2Fixture.keyLog, QUICVersion2Fixture.parts, version: QUICDecoder.version2, suite: 0x1303,
            first: "hello ")
    }

    @Test("Without secrets only Initial packets open")
    func noSecrets() {
        var connection = QUICConnection()
        let packets = QUICVersion1Fixture.parts.flatMap {
            connection.receive(Data(base64Encoded: $0.base64, options: .ignoreUnknownCharacters)!, fromServer: $0.fromServer)
        }
        #expect(packets.allSatisfy { $0.isOpened == ($0.kind == .initial) } && packets.contains { $0.kind == .oneRTT })
    }

    @Test("The requests that a client repeats after the server refused its early data")
    func refusedEarlyData() {
        typealias Fixture = QUICRefusedEarlyDataFixture
        var connection = QUICConnection(keyLog: .parse(Fixture.keyLog))
        var early = Data(), repeated = Data()
        for (fromServer, text) in Fixture.parts {
            let datagram = Data(base64Encoded: text, options: .ignoreUnknownCharacters)!
            for packet in connection.receive(datagram, fromServer: fromServer) where !fromServer {
                for part in packet.streams where part.streamID == 0 {
                    if packet.kind == .zeroRTT { early += part.bytes } else { repeated += part.bytes }
                }
            }
        }
        #expect(!early.isEmpty && early == repeated)
    }

    @Test("The short packet of RFC 9001 appendix A.5")
    func shortPacket() throws {
        let secret = hexBytes("9ac312a7f877468ebe69422748ad00a1 5443f18203a07d6060f688f30f21632b")
        let keys = try #require(QUICPacketKeys(trafficSecret: secret, aead: .chacha20Poly1305, version: 1))
        let packet = hexBytes("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
        let (header, number) = try #require(keys.openHeader(packet, numberAt: 1, largest: 654_360_563))
        #expect(header == hexBytes("4200bff4") && number == 654_360_564)
        #expect(keys.openPayload(packet, header: header, number: number) == Data([1]))
        #expect(QUICPacketKeys.number(0x9B32, bits: 16, expected: 0xA82F_30EB) == 0xA82F_9B32)
    }

    @Test("The Retry packet of RFC 9001 appendix A.4")
    func retry() throws {
        let retry = hexBytes("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
        // The client's first packet has the connection ID that the tag covers.
        var connection = QUICConnection()
        let early = connection.receive(retry, fromServer: true).first
        #expect(early?.hasValidRetryTag == false)
        _ = connection.receive(firstPacket, fromServer: false)
        let packets = connection.receive(retry, fromServer: true)
        let packet = try #require(packets.first)
        #expect(packet.kind == .retry && packet.token == Data("token".utf8) && packet.hasValidRetryTag)
    }
    /// A small Initial packet with the connection ID 8394c8f03e515708.
    private let firstPacket: Data = {
        var header = hexBytes("c300000001088394c8f03e5157080000 4017 00000002")
        let plain = Data([1, 0, 0])
        let keys = QUICDecoder.deriveInitialKeys(dcid: hexBytes("8394c8f03e515708"), version: 1)
        var nonce = keys.iv
        nonce[nonce.endIndex - 1] ^= 2
        let sealed = TestAEAD.seal(plain, key: keys.key, nonce: nonce, authenticating: header)
        let sample = Array(sealed.prefix(16))
        var mask = sample
        AESBlockCipher(keys.hp)!.encrypt(&mask)
        header[0] ^= mask[0] & 15
        for index in 0..<4 { header[18 + index] ^= mask[index + 1] }
        return header + sealed
    }()

    @Test("Frames, and what comes after one that is not known")
    func frames() throws {
        let (frames, unread) = QUICFrame.parseAll(hexBytes("""
            03 0a 01 01 02 00 03 01 02 03  04 04 4100 05  15 08 10  18 01 00 04 01020304 000102030405060708090a0b0c0d0e0f
            1c 4128 06 03 627965  00 00 00  21 01
            """))
        let expected: [QUICFrame] = [
            .acknowledgment(.init(delay: 1, ranges: [8...10, 3...6], congestion: .init(ect0: 1, ect1: 2, congestionExperienced: 3))),
            .resetStream(streamID: 4, error: 0x100, finalSize: 5), .streamDataBlocked(streamID: 8, limit: 16),
            .newConnectionID(sequence: 1, retirePriorTo: 0, connectionID: Data([1, 2, 3, 4]), resetToken: Data(0..<16)),
            .connectionClose(QUICTransportError(rawValue: 0x128), frameType: 6, reason: "bye"), .padding(count: 3),
        ]
        #expect(frames == expected)
        #expect(unread == Data([0x21, 1]))
        #expect(QUICTransportError(rawValue: 0x128).alert?.descriptionName == "handshake_failure")
        #expect(QUICFrame.parseAll(hexBytes("02 01 00 00 05")).unread.count == 5)
    }

    @Test("Stream data out of order, repeated and too far ahead")
    func streams() {
        var buffer = QUICStreamBuffer(maximumGap: 100)
        var results = [Data]()
        for (hex, offset, isFinal) in [("0405", 3, true), ("09", 1000, false), ("0102", 0, false), ("01020304", 0, false), ("03", 2, false)] {
            results.append(buffer.add(hexBytes(hex), at: UInt64(offset), isFinal: isFinal))
        }
        #expect(results == [Data(), Data(), Data([1, 2]), Data([3, 4, 5]), Data()])
        #expect(buffer.isComplete && buffer.offset == 5)
    }

    @Test("Transport parameters with a structure")
    func parameters() throws {
        let parameters = QUICTransportParameters.parse(hexBytes("""
            02 10 000102030405060708090a0b0c0d0e0f  11 08 00000001 6b3343cf  20 04 80010000  6ab2 00
            0d 2d c6120005 01bb 20010db8000000000000000000000005 01bc 04 aabbccdd 0f0e0d0c0b0a09080706050403020100
            """))
        #expect(parameters.statelessResetToken == Data(0..<16) && parameters.greasesQUICBit)
        #expect(parameters.versionInformation == .init(chosen: 1, available: [QUICDecoder.version2]))
        #expect(parameters.maxDatagramFrameSize == 65536)
        let address = try #require(parameters.preferredAddress)
        #expect(address.ipv4.description == "198.18.0.5" && address.ipv4Port == 443)
        #expect(address.ipv6.description == "2001:db8::5" && address.ipv6Port == 444 && address.connectionID.count == 4)
        #expect(QUICTransportParameters.name(of: 27 + 31 * 7) == "reserved" && QUICTransportParameters.name(of: 0x0D) == "preferred_address")
    }
}
