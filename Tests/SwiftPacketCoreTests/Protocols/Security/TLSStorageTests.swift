import Foundation
import SwiftPacketCore
import SwiftPacketTestSupport
import Testing

@Suite("TLS record and handshake storage")
struct TLSStorageTests {
    private let client = TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody())
    private let server = TLSFixtures.handshake(type: 2, TLSFixtures.serverHelloBody())
    private let cert = TLSFixtures.handshake(type: 11, TLSFixtures.certificateBody())

    private func record(_ payload: [UInt8]) -> [UInt8] {
        TLSFixtures.record(type: 22, payload)
    }

    private func compare(_ bytes: [UInt8]) throws {
        // Nonzero indices exercise both the input slice and nested handshake slices.
        let input = Data([7, 8, 9] + bytes).dropFirst(3)
        let packet = try TLSDecoder.parse(input)
        let stream = try TLSDecoder.parseOwnedStream(input)
        #expect(stream.layerContents == packet.layerContents)
        #expect(stream.isTruncated == packet.isTruncated)
        #expect(stream.alerts == packet.alerts)
        #expect(stream.records.count == packet.records.count)
        for (a, b) in zip(stream.records, packet.records) {
            #expect(a.contentType == b.contentType)
            #expect(a.legacyVersion == b.legacyVersion)
            #expect(a.declaredLength == b.declaredLength)
            #expect(a.fragment == b.fragment)
        }
        #expect(stream.clientHello?.random == packet.clientHello?.random)
        #expect(stream.clientHello?.ja3 == packet.clientHello?.ja3)
        #expect(stream.clientHello?.serverName == packet.clientHello?.serverName)
        #expect(stream.serverHello?.random == packet.serverHello?.random)
        #expect(stream.serverHello?.ja3s == packet.serverHello?.ja3s)
        #expect(stream.certificateDERs == packet.certificateDERs)
        #expect(stream.certificates.map(\.der) == packet.certificates.map(\.der))
    }

    @Test("Every ClientHello record split and every captured prefix")
    func splits() throws {
        let full = record(client)
        for cut in 0...client.count {
            try compare(record(Array(client[..<cut])) + record(Array(client[cut...])))
        }
        for end in 5...full.count { try compare(Array(full.prefix(end))) }
    }

    @Test("Record growth preserves order, consumed length and CCS boundaries")
    func flights() throws {
        let ccs = TLSFixtures.record(type: 20, [1])
        let alert = TLSFixtures.record(type: 21, [1, 0])
        let fragment = record(Array(cert.prefix(90)))
        let rest = record(Array(cert.dropFirst(90)))
        try compare(record(server + cert))
        try compare(record(server) + fragment + rest)
        try compare(record(client) + ccs + record(server) + fragment + rest)
        try compare(fragment + ccs + rest)
        try compare(record(client) + ccs + record([255, 1, 2]))
        for n in [1, 2, 3, 4, 5, 9, 33] {
            let bytes = (0..<n).flatMap { TLSFixtures.record(type: 23, [UInt8($0)]) }
            let tls = try TLSDecoder.parseOwnedStream(Data(bytes + alert + [0, 0, 0, 0, 0]))
            #expect(tls.records.count == n + 1)
            #expect(tls.records.dropLast().map(\.fragment) == (0..<n).map { Data([UInt8($0)]) })
            #expect(tls.consumedBytes == bytes.count + alert.count)
            #expect(tls.isTruncated)
        }
        for invalid in [[], [22], [22, 3, 3, 0], [0, 3, 3, 0, 0]] as [[UInt8]] {
            #expect(throws: SwiftPacketCore.DecodingError.self) { try TLSDecoder.parseOwnedStream(Data(invalid)) }
        }
    }

    @Test("Packet hello fields survive reuse of borrowed backing memory")
    func borrowed() throws {
        var bytes = record(client)
        try bytes.withUnsafeMutableBytes { (raw: UnsafeMutableRawBufferPointer) in
            let view = Data(bytesNoCopy: raw.baseAddress!, count: raw.count, deallocator: .none)
            let hello = try #require(TLSDecoder.parse(view).clientHello)
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            #expect(hello.random == Data(0..<32))
        }
    }

    @Test("Retained hello and certificate survive stream buffer mutation")
    func retained() throws {
        var buffer = Data(record(server + cert))
        let tls = try TLSDecoder.parseOwnedStream(buffer)
        buffer.resetBytes(in: buffer.indices)
        #expect(tls.layerContents == Data(record(server + cert)))
        #expect(tls.serverHello?.cipherSuite == 0xC02F)
        #expect(tls.certificates.first?.subject.commonName == "test.swiftpacket.example")
    }

    @Test("Complete records followed by packed, partial and repeated handshakes")
    func separateMessages() throws {
        try compare(record(server) + record(client) + record(server + cert))
        try compare(record(server) + record(cert) + record(cert))
        try compare(record(server) + TLSFixtures.record(type: 20, [1]) + record(cert))
        for cut in 0...cert.count {
            let prefix = record(server) + record(Array(cert.prefix(cut)))
            try compare(prefix)
            try compare(prefix + record(Array(cert.dropFirst(cut))))
        }
    }
}
