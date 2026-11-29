import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ByteDiff")
struct ByteDiffTests {
    @Test("ByteDiff detects equal, modified, inserted, and deleted byte hunks")
    func byteDiffOperations() {
        let base = Data([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
        // Identical
        #expect(ByteDiff.diff(base, base) == [.equal(lhs: 0..<8, rhs: 0..<8)])

        // Inserted 4-byte VLAN tag in the middle (at offset 4)
        let withTag = Data([0x00, 0x11, 0x22, 0x33, 0x81, 0x00, 0x00, 0x64, 0x44, 0x55, 0x66, 0x77])
        let insDiff = ByteDiff.diff(base, withTag)
        #expect(insDiff == [
            .equal(lhs: 0..<4, rhs: 0..<4),
            .inserted(rhs: 4..<8),
            .equal(lhs: 4..<8, rhs: 8..<12),
        ])

        // Deleted bytes
        let delDiff = ByteDiff.diff(withTag, base)
        #expect(delDiff == [
            .equal(lhs: 0..<4, rhs: 0..<4),
            .deleted(lhs: 4..<8),
            .equal(lhs: 8..<12, rhs: 4..<8),
        ])

        // Modified byte
        var modified = base
        modified[3] = 0xFF
        let modDiff = ByteDiff.diff(base, modified)
        #expect(modDiff == [
            .equal(lhs: 0..<3, rhs: 0..<3),
            .modified(lhs: 3..<4, rhs: 3..<4),
            .equal(lhs: 4..<8, rhs: 4..<8),
        ])

        let formatted = ByteDiff.format(base, modified)
        #expect(formatted.contains("- 0x0003: 33"))
        #expect(formatted.contains("+ 0x0003: ff"))
    }
}
