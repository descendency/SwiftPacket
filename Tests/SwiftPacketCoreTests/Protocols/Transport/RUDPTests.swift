import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("RUDP")
struct RUDPTests {
    @Test("RUDP decode and serialize with checksum")
    func rudpRoundTrip() throws {
        let rudp = RUDP(
            syn: true,
            ack: true,
            sequenceNumber: 12,
            ackNumber: 11)
        let wire = try serializeLayers(
            [rudp, Payload(Data("hello".utf8))],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .rudp, using: .standard)
        let decoded = try #require(packet.layer(RUDP.self))
        #expect(decoded.syn && decoded.ack && !decoded.rst)
        #expect(decoded.sequenceNumber == 12)
        #expect(decoded.ackNumber == 11)
        #expect(decoded.checksum != 0)
        #expect(String(data: decoded.payload, encoding: .utf8) == "hello")
    }

    @Test("CHK selects whether the checksum covers the data")
    func checksumCoverage() throws {
        let data = Payload(Data("abcd".utf8))
        let headerOnly = try serializeLayers([RUDP(ack: true, sequenceNumber: 1, ackNumber: 2), data])
        #expect(internetChecksum(Data(headerOnly.prefix(6))) == 0)
        let full = try serializeLayers([RUDP(ack: true, chk: true, sequenceNumber: 1, ackNumber: 2), data])
        #expect(internetChecksum(full) == 0)
    }
}
