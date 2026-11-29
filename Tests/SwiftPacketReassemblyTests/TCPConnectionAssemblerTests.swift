import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

@Suite("TCPConnectionAssembler")
struct TCPConnectionAssemblerTests: TCPPacketBuilding, DocumentationAddresses {
    @Test("TCPConnectionAssembler pairs client and server streams and tracks bidirectional lifecycle")
    func tcpConnectionAssembler() async throws {
        let assembler = TCPConnectionAssembler()
        let syn = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 50000, dstPort: 80, seq: 1000, syn: true)
        let synAck = try tcpPacket(
            srcIP: Self.ipB, dstIP: Self.ipA, srcPort: 80, dstPort: 50000, seq: 2000,
            syn: true, ack: true)
        let req = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 50000, dstPort: 80,
            seq: 1001, ack: true, psh: true, payload: Data("GET / HTTP/1.1\r\n\r\n".utf8))
        let resp = try tcpPacket(
            srcIP: Self.ipB, dstIP: Self.ipA, srcPort: 80, dstPort: 50000,
            seq: 2001, ack: true, psh: true, payload: Data("HTTP/1.1 200 OK\r\n\r\n".utf8))
        let clientFin = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 50000, dstPort: 80,
            seq: 1019, ack: true, fin: true)
        let serverFin = try tcpPacket(
            srcIP: Self.ipB, dstIP: Self.ipA, srcPort: 80, dstPort: 50000,
            seq: 2020, ack: true, fin: true)

        _ = await assembler.process(syn)
        _ = await assembler.process(synAck)
        let reqEvents = await assembler.process(req)
        let respEvents = await assembler.process(resp)

        #expect(reqEvents.count == 1)
        #expect(reqEvents[0].direction == .clientToServer)
        #expect(String(data: reqEvents[0].data, encoding: .utf8) == "GET / HTTP/1.1\r\n\r\n")
        #expect(reqEvents[0].isConnectionClosed == false)

        #expect(respEvents.count == 1)
        #expect(respEvents[0].direction == .serverToClient)
        #expect(respEvents[0].connection == reqEvents[0].connection)
        #expect(String(data: respEvents[0].data, encoding: .utf8) == "HTTP/1.1 200 OK\r\n\r\n")

        let snap = try #require(await assembler.snapshot(for: reqEvents[0].connection))
        #expect(snap.clientBytes == 18)
        #expect(snap.serverBytes == 19)
        #expect(!snap.clientClosed && !snap.serverClosed)

        let cFinEvents = await assembler.process(clientFin)
        #expect(cFinEvents.last?.isEnd == true)
        #expect(cFinEvents.last?.isConnectionClosed == false)

        let sFinEvents = await assembler.process(serverFin)
        #expect(sFinEvents.last?.isEnd == true)
        #expect(sFinEvents.last?.isConnectionClosed == true)
        #expect(await assembler.connectionCount == 0)
    }
}
