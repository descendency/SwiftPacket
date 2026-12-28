import Foundation
import Testing

@testable import SwiftPacketCore

@Suite("Raw bytes")
struct RawBytesTests {
    @Test("Searching raw bytes stays inside the range")
    func searchRawBytes() {
        let bytes = Data(repeating: 0x20, count: 40) + [0x0A, 0x80, 0x0A]
        bytes.withUnsafeBytes { raw in
            #expect(raw.firstOffset(of: 0x0A, in: 0..<43) == 40)
            #expect(raw.firstOffset(of: 0x0A, in: 0..<40) == nil)
            #expect(raw.firstOffset(of: 0x0A, in: 41..<43) == 42)
            #expect(raw.firstOffset(of: 0x0A, in: 43..<43) == nil)
            for start in 0...41 {
                #expect(raw.isASCII(in: start..<41))
                #expect(!raw.isASCII(in: start..<42))
            }
            #expect(raw.isASCII(in: 42..<43))
        }
    }
}
