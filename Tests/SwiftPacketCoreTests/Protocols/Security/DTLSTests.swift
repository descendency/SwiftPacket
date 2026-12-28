import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("DTLS")
struct DTLSTests: TLSHelloBuilding {
    @Test("SP-07: DTLS 1.2/1.3 record decoding, fragmented handshake reassembly, and dd3 JA4")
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
        #expect(dtls.ja4?.hasPrefix("dd3d") == true)
    }

    /// A plaintext epoch-0 record.
    private static func record(type: UInt8, _ fragment: [UInt8]) -> [UInt8] {
        let header: [UInt8] = [type, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0]
        return header + TLSFixtures.u16(UInt16(fragment.count)) + fragment
    }

    /// One handshake fragment with its 12-byte header.
    private static func fragment(
        type: UInt8 = 1, total: Int, sequence: Int = 0, offset: Int, _ bytes: [UInt8]
    ) -> [UInt8] {
        func u24(_ value: Int) -> [UInt8] {
            [UInt8(value >> 16), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
        }
        let start = [type] + u24(total) + TLSFixtures.u16(UInt16(sequence))
        return start + u24(offset) + u24(bytes.count) + bytes
    }

    @Test("headers claiming long messages reserve no memory for them")
    func claimedLengthsCostNothing() throws {
        // 9,600 headers, each claiming 64 KiB and followed by one byte.
        var flight: [UInt8] = []
        for first in stride(from: 0, to: 9_600, by: 1_200) {
            let fragments = (first..<first + 1_200).flatMap {
                Self.fragment(total: 65_536, sequence: $0, offset: 0, [0])
            }
            flight += Self.record(type: 22, fragments)
        }
        let before = Self.peakMemory()
        let dtls = try DTLSDecoder.parse(Data(flight))
        let growth = Self.peakMemory() - before
        #expect(dtls.records.count == 8)
        #expect(dtls.clientHello == nil)
        #expect(dtls.isTruncated)
        // The claims add up to 600 MiB. The limit leaves room for tests
        // running at the same time.
        #expect(growth < 300 << 20, "grew by \(growth >> 20) MiB")
    }

    /// The most memory the process has had resident, in bytes (0 where it is
    /// not measured).
    private static func peakMemory() -> Int {
        #if canImport(Darwin)
            var usage = rusage()
            getrusage(RUSAGE_SELF, &usage)
            return Int(usage.ru_maxrss)
        #else
            return 0
        #endif
    }

    @Test("fragments reassemble in any order, overlapping or repeated")
    func fragmentOrder() throws {
        let body = [UInt8](Self.buildTLSClientHelloBody(sni: "webrtc.example.com", isDTLS: true))
        func parse(_ ranges: [Range<Int>]) throws -> DTLS {
            let fragments = ranges.flatMap { range in
                Self.fragment(total: body.count, offset: range.lowerBound, Array(body[range]))
            }
            return try DTLSDecoder.parse(Data(Self.record(type: 22, fragments)))
        }
        let end = body.count
        let complete: [[Range<Int>]] = [
            [0..<end], [40..<end, 0..<40], [0..<50, 30..<end], [0..<end, 0..<end],
            [60..<end, 0..<0, 0..<20, 20..<60],
        ]
        for ranges in complete {
            let dtls = try parse(ranges)
            #expect(dtls.serverName == "webrtc.example.com")
            #expect(!dtls.isTruncated)
        }
        // Enough bytes, but with a hole.
        for ranges in [[0..<40, 50..<end], [50..<end, 50..<end]] {
            let dtls = try parse(ranges)
            #expect(dtls.clientHello == nil)
            #expect(dtls.isTruncated)
        }
    }

    @Test("a handshake message without a body is complete")
    func emptyMessage() throws {
        let done = Self.fragment(type: 14, total: 0, offset: 0, [])
        #expect(try !DTLSDecoder.parse(Data(Self.record(type: 22, done))).isTruncated)
    }

    @Test("bytes that are not a record are not part of the layer")
    func contentsBeforeGarbage() throws {
        let alert = Self.record(type: 21, [1, 0])
        let dtls = try DTLSDecoder.parse(Data(alert + [UInt8](repeating: 0xFF, count: 30)))
        #expect(dtls.layerContents == Data(alert))
        #expect(dtls.isTruncated)
    }

    @Test("DTLS 1.3 encrypted records after plaintext ones are not truncation")
    func encryptedRecordsFollow() throws {
        let alert = Self.record(type: 21, [1, 0])
        let encrypted: [UInt8] = [0x2E, 0, 1, 0, 24] + [UInt8](repeating: 0xAA, count: 24)
        let dtls = try DTLSDecoder.parse(Data(alert + encrypted))
        #expect(dtls.records.count == 1)
        #expect(dtls.layerContents == Data(alert))
        #expect(!dtls.isTruncated)
    }

    @Test("versionName is the highest offered DTLS version")
    func versionName() throws {
        let versions = TLSFixtures.ext(43, [4, 0xFE, 0xFC, 0xFE, 0xFD])
        let body = TLSFixtures.clientHello(version: 0xFEFD, isDTLS: true, extensions: versions)
        #expect(TLSClientHello.parse(body, isDTLS: true)?.versionName == "DTLS 1.3")
    }
}
