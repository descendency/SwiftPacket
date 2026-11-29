import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Protocol helpers — TCPFlags, TLS names, HTTP header block, SSH framer")
struct ProtocolHelperTests: PrivateAddresses {
    @Test("TCPFlags, TLS names + HRR precedence, HTTP rawHeaderBlock/DPD, and SSHBinaryPacketFramer")
    func protocolHelpers() throws {
        // TCPFlags
        let tcp = TCP(sourcePort: 1000, destinationPort: 443, flags: [.syn, .ack])
        #expect(tcp.syn && tcp.ack && !tcp.fin && !tcp.rst)
        #expect(tcp.flags.rawValue == 0x0012)
        let tcpWire = try serializeLayers(
            [IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB), tcp],
            options: .init(fixLengths: true, computeChecksums: true))
        let decodedTCP = try #require(
            Packet.decode(tcpWire, startingAt: .ipv4, using: .standard).layer(TCP.self))
        #expect(decodedTCP.flags == [.syn, .ack])

        // TLS names + coalesced HelloRetryRequest followed by real ServerHello
        #expect(TLS.versionName(for: 0x0304) == "TLS 1.3")
        #expect(TLS.cipherSuiteName(for: 0x1301) == "TLS_AES_128_GCM_SHA256")
        #expect(TLS.cipherSuiteName(for: 0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")

        func serverHelloRecord(random: [UInt8], cipher: UInt16) -> [UInt8] {
            var body: [UInt8] = [0x03, 0x03] + random + [0x00]
            body += [UInt8(cipher >> 8), UInt8(cipher & 0xFF), 0x00]
            body += [0x00, 0x06, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]  // supported_versions=1.3
            let hs: [UInt8] = [2, 0, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
            return [22, 0x03, 0x03, UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)] + hs
        }

        let hrr = serverHelloRecord(random: Array(TLSServerHello.helloRetryRequestRandom), cipher: 0x1301)
        let realSH = serverHelloRecord(random: [UInt8](repeating: 0x42, count: 32), cipher: 0x1302)

        let hrrOnly = try TLSDecoder.parse(Data(hrr))
        #expect(hrrOnly.serverHello?.isHelloRetryRequest == true)
        #expect(hrrOnly.consumedBytes == hrr.count)
        #expect(hrrOnly.records.first?.isComplete == true)
        #expect(hrrOnly.records.first?.wireLength == hrr.count)

        let combined = try TLSDecoder.parse(Data(hrr + realSH))
        #expect(combined.serverHello?.isHelloRetryRequest == false)
        #expect(combined.serverHello?.cipherSuite == 0x1302)
        #expect(combined.serverHello?.cipherSuiteName == "TLS_AES_256_GCM_SHA384")
        #expect(combined.serverHello?.negotiatedVersionName == "TLS 1.3")

        // HTTP DPD + rawHeaderBlock + HEAD body framing
        let reqData = Data("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n".utf8)
        #expect(HTTPFramer.looksLikeHTTPRequest(reqData) == true)
        #expect(HTTPFramer.looksLikeHTTPResponse(reqData) == false)
        if case let .message(msg) = HTTPFramer.parse(reqData) {
            #expect(String(data: msg.rawHeaderBlock, encoding: .utf8) == "Host: example.com\r\nUser-Agent: test")
        } else {
            Issue.record("Expected HTTP message")
        }

        let respData = Data("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n".utf8)
        #expect(HTTPFramer.looksLikeHTTPResponse(respData) == true)
        if case let .message(resp) = HTTPFramer.parse(respData) {
            #expect(resp.bodyFraming == .length(500))
            #expect(resp.bodyFraming(forRequestMethod: "HEAD") == .none)
            #expect(resp.bodyFraming(forRequestMethod: "GET") == .length(500))
        } else {
            Issue.record("Expected HTTP response")
        }

        // SSH DPD + SSHBinaryPacketFramer
        #expect(SSHIdentification.looksLikeSSH(Data("SSH-2.0-OpenSSH_9.6\r\n".utf8)) == true)
        #expect(SSHIdentification.looksLikeSSH(Data("GET / HTTP/1.1\r\n".utf8)) == false)
        #expect(SSHBinaryPacketFramer.parse(Data([0, 0, 0])) == .incomplete)
        #expect(SSHBinaryPacketFramer.parse(Data([0, 0, 0, 1, 0])) == .malformed)  // packetLength < 2
        #expect(SSHBinaryPacketFramer.parse(Data([0, 0, 0, 4, 5, 0, 0, 0])) == .malformed)  // pad >= len
        let sshPkt = Data([0, 0, 0, 8, 3, 0x14, 0xAA, 0xBB, 0xCC, 0, 0, 0])  // len=8, pad=3, payload=4 bytes
        #expect(SSHBinaryPacketFramer.parse(sshPkt.prefix(8)) == .incomplete)
        #expect(
            SSHBinaryPacketFramer.parse(sshPkt)
                == .packet(payload: Data([0x14, 0xAA, 0xBB, 0xCC]), consumed: 12))
    }
}
