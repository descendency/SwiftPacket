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

    @Test("Nothing in, nothing out")
    func empty() {
        #expect(LowercaseHex.string([UInt8]()) == "")
        #expect(LowercaseHex.string([UInt8](), separator: ":") == "")
    }
}
