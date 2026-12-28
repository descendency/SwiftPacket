import SwiftPacketCore
import Testing

@Suite("Comparison without ASCII case")
struct ASCIICaseTests {
    @Test("agrees with lowercasing A–Z for every pair of ASCII characters")
    func everyPair() {
        func lower(_ byte: UInt8) -> UInt8 { byte >= 0x41 && byte <= 0x5A ? byte + 0x20 : byte }
        for a in UInt8(0)..<128 {
            for b in UInt8(0)..<128 {
                let (x, y) = (String(UnicodeScalar(a)), String(UnicodeScalar(b)))
                let expected = lower(a) == lower(b)
                #expect(x.equalsIgnoringASCIICase(y) == expected, "\(a) and \(b)")
            }
        }
    }

    @Test("compares whole strings, and folds no other scripts")
    func strings() {
        #expect("Content-Length".equalsIgnoringASCIICase("content-LENGTH"))
        #expect("".equalsIgnoringASCIICase(""))
        #expect(!"Content-Length".equalsIgnoringASCIICase("Content-Lengt"))
        #expect(!"Content-Length".equalsIgnoringASCIICase("Content-Lengtx"))
        #expect(!"Tranſfer".equalsIgnoringASCIICase("Transfer"))
        #expect(!"É".equalsIgnoringASCIICase("é"))
    }
}
