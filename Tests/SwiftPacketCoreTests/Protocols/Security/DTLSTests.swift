import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("DTLS")
struct DTLSTests: TLSHelloBuilding {
    @Test("SP-07: DTLS 1.2/1.3 record decoding, fragmented handshake reassembly, and d13 JA4")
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
        #expect(dtls.ja4?.hasPrefix("d13d") == true)
    }
}
