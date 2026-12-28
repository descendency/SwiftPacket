import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("TCP")
struct TCPTests {
    @Test("TCP flags, header length, and options")
    func tcp() throws {
        let bytes: [UInt8] = [
            0x00, 0x50, 0x1F, 0x90,
            0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x02,
            0x60, 0x12, 0xFF, 0xFF,
            0x00, 0x00, 0x00, 0x00,
            0x02, 0x04, 0x05, 0xB4,  // MSS option
            0x41, 0x42,  // payload "AB"
        ]
        let result = try TCPDecoder().decode(Data(bytes))
        let tcp = try #require(result.layer as? TCP)
        #expect(tcp.sourcePort == 80)
        #expect(tcp.destinationPort == 8080)
        #expect(tcp.headerLength == 24)
        #expect(tcp.syn && tcp.ack)
        #expect(!tcp.fin && !tcp.rst)
        #expect(tcp.options.count == 4)
        #expect(Array(tcp.payload) == [0x41, 0x42])
    }

    @Test("options over 40 bytes throw instead of giving a wrong data offset")
    func oversizeOptions() throws {
        let lengthsOnly = SerializeOptions(fixLengths: true, computeChecksums: false)
        func wire(optionBytes: Int) throws -> Data {
            let options = Data(repeating: 1, count: optionBytes)
            return try serializeLayers(
                [TCP(sourcePort: 1, destinationPort: 2, options: options)], options: lengthsOnly)
        }
        #expect(throws: SerializationError.valueTooLarge(.tcp, field: "data offset")) { try wire(optionBytes: 44) }
        #expect(try wire(optionBytes: 40).count == 60)
    }
}
