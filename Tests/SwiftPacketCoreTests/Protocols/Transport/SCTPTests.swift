import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("SCTP")
struct SCTPTests: RawIPv4Building, DocumentationAddresses {
    @Test("SCTP decodes its common header and chunk list")
    func sctp() {
        var sctp: [UInt8] = [0x1F, 0x90, 0x00, 0x50]  // 8080 -> 80
        sctp += [0xDE, 0xAD, 0xBE, 0xEF]  // verification tag
        sctp += [0x00, 0x00, 0x00, 0x00]  // checksum
        sctp += [0, 3, 0x00, 0x14] + Array(repeating: 0x11, count: 16)  // DATA, len 20
        sctp += [4, 0, 0x00, 0x05, 0x22, 0x00, 0x00, 0x00]  // HEARTBEAT len 5 + 3 pad
        let packet = Self.decode(proto: 132, sctp)

        #expect(packet.summary == "IPv4 | SCTP")
        let layer = packet.layer(SCTP.self)
        #expect(layer?.sourcePort == 8080)
        #expect(layer?.destinationPort == 80)
        #expect(layer?.verificationTag == 0xDEAD_BEEF)
        #expect(layer?.chunks.count == 2)
        #expect(layer?.chunks.first?.typeName == "DATA")
        #expect(layer?.chunks.first?.value.count == 16)
        #expect(layer?.chunks.last?.typeName == "HEARTBEAT")
        #expect(layer?.chunks.last?.value.count == 1)
    }

    @Test("SCTP DATA/INIT/SACK chunk decoding and CRC-32C validation round-trip")
    func sctpChunksAndCRC32C() throws {
        // DATA chunk: TSN=10, streamID=2, seq=5, protoID=60, payload="hi!"
        let dataValue = Data([
            0, 0, 0, 10,  // TSN
            0, 2,         // stream ID
            0, 5,         // stream seq
            0, 0, 0, 60,  // payload protocol ID
            0x68, 0x69, 0x21,  // "hi!"
        ])
        // INIT chunk: initiateTag=0x11223344, a_rwnd=65536, out=10, in=10, initTSN=100
        let initValue = Data([
            0x11, 0x22, 0x33, 0x44,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x0A, 0x00, 0x0A,
            0x00, 0x00, 0x00, 100,
        ])
        // SACK chunk: cumTSN=9, a_rwnd=32768, 1 gap ack block (2..4), 1 dup TSN (11)
        let sackValue = Data([
            0, 0, 0, 9,
            0, 0, 0x80, 0,
            0, 1, 0, 1,
            0, 2, 0, 4,
            0, 0, 0, 11,
        ])
        let sctp = SCTP(
            sourcePort: 5000,
            destinationPort: 6000,
            verificationTag: 0xCAFE_BABE,
            chunks: [
                SCTPChunk(type: 0, flags: 0x03, value: dataValue),
                SCTPChunk(type: 1, flags: 0, value: initValue),
                SCTPChunk(type: 3, flags: 0, value: sackValue),
            ])
        let ip = IPv4(proto: .sctp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let wire = try serializeLayers(
            [ip, sctp], options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let decoded = try #require(packet.layer(SCTP.self))
        #expect(decoded.sourcePort == 5000)
        #expect(decoded.destinationPort == 6000)
        #expect(decoded.verificationTag == 0xCAFE_BABE)
        #expect(decoded.isChecksumValid == true)
        #expect(decoded.chunks.count == 3)

        let dataChunk = try #require(decoded.chunks[0].dataChunk)
        #expect(dataChunk.tsn == 10)
        #expect(dataChunk.streamIdentifier == 2)
        #expect(dataChunk.streamSequenceNumber == 5)
        #expect(dataChunk.payloadProtocolID == 60)
        #expect(dataChunk.beginFragment && dataChunk.endFragment && !dataChunk.unordered)
        #expect(String(data: dataChunk.userData, encoding: .utf8) == "hi!")

        let initChunk = try #require(decoded.chunks[1].initChunk)
        #expect(initChunk.initiateTag == 0x1122_3344)
        #expect(initChunk.advertisedReceiverWindowCredit == 65_536)
        #expect(initChunk.outboundStreams == 10)
        #expect(initChunk.inboundStreams == 10)
        #expect(initChunk.initialTSN == 100)

        let sackChunk = try #require(decoded.chunks[2].sackChunk)
        #expect(sackChunk.cumulativeTSNAck == 9)
        #expect(sackChunk.advertisedReceiverWindowCredit == 32_768)
        #expect(sackChunk.gapAckBlocks.count == 1)
        #expect(sackChunk.gapAckBlocks[0].start == 2 && sackChunk.gapAckBlocks[0].end == 4)
        #expect(sackChunk.duplicateTSNs == [11])

        // Flipping a byte invalidates CRC-32C.
        var corrupted = wire
        corrupted[corrupted.count - 1] ^= 0xFF
        let bad = try #require(
            Packet.decode(corrupted, startingAt: .ipv4, using: .standard).layer(SCTP.self))
        #expect(bad.isChecksumValid == false)
    }

    @Test("a SACK with more than 1,024 gap blocks keeps its duplicate TSNs")
    func manyGapBlocks() {
        var value = Data([0, 0, 0, 1, 0, 0, 0, 1, 0x04, 0x01, 0, 1])  // 1,025 gaps, 1 duplicate
        value += Data(repeating: 0xEE, count: 1_025 * 4)
        value += Data([0xDE, 0xAD, 0xBE, 0xEF])
        let sack = SCTPChunk(type: 3, value: value).sackChunk
        #expect(sack?.gapAckBlocks.count == 1_025)
        #expect(sack?.duplicateTSNs == [0xDEAD_BEEF])
    }

    @Test("CRC-32C matches the RFC 3720 test vectors")
    func crc32cVectors() {
        #expect(crc32c(Data()) == 0)
        #expect(crc32c(Data("123456789".utf8)) == 0xE306_9283)
        #expect(crc32c(Data(count: 32)) == 0x8A91_36AA)
        #expect(crc32c(Data(repeating: 0xFF, count: 32)) == 0x62A8_AB43)
        #expect(crc32c(Data(0..<32)) == 0x46DD_794E)
    }
}
