import Foundation
import Testing

@testable import SwiftPacketCore

@Suite("Lowercase hex")
struct LowercaseHexTests {
    private let everyByte = Array(UInt8.min...UInt8.max)

    @Test("Bytes match String(format:), with and without a separator")
    func bytes() {
        let expected = everyByte.map { String(format: "%02x", $0) }
        #expect(LowercaseHex.string(everyByte) == expected.joined())
        #expect(LowercaseHex.string(everyByte, separator: ":") == expected.joined(separator: ":"))
        // A slice does not start at index zero.
        #expect(LowercaseHex.string(Data(everyByte).dropFirst(250)) == "fafbfcfdfeff")
    }

    @Test("16-bit values keep their leading zeros")
    func values() {
        let values: [UInt16] = [0, 1, 0x0a0b, 0x1301, 0xc02f, .max]
        #expect(LowercaseHex.commaSeparated(values) == "0000,0001,0a0b,1301,c02f,ffff")
        #expect(LowercaseHex.commaSeparated(CollectionOfOne(0x00ff)) == "00ff")
    }

    @Test("Nothing in, nothing out")
    func empty() {
        #expect(LowercaseHex.string([UInt8]()) == "")
        #expect(LowercaseHex.string([UInt8](), separator: ":") == "")
        #expect(LowercaseHex.commaSeparated([UInt16]()) == "")
    }
}
