import Foundation
import Testing
import SwiftPacketCore

@Suite("UDP length")
struct UDPLengthTests {
    @Test("a datagram over 65,535 bytes throws instead of wrapping its length")
    func oversizeDatagram() throws {
        let lengthsOnly = SerializeOptions(fixLengths: true, computeChecksums: false)
        let udp = UDP(sourcePort: 1, destinationPort: 2)
        #expect(throws: SerializationError.valueTooLarge(.udp, field: "length")) {
            try serializeLayers([udp, Payload(Data(count: 65_528))], options: lengthsOnly)
        }
        #expect(try serializeLayers([udp, Payload(Data(count: 65_527))], options: lengthsOnly).count == 65_535)
    }
}
