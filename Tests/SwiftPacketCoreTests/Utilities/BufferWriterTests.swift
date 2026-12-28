import Foundation
import Testing

@testable import SwiftPacketCore

@Suite("Buffer writer")
struct BufferWriterTests {
    @Test("Numbers in decimal and hexadecimal")
    func numbers() {
        for value in [0, 9, 10, 99, 100, 65_535, 99_999_999, 100_000_000, 300_000_000_000_000_007, UInt64.max] {
            #expect(BufferWriter.string(capacity: 20) { $0.appendDecimal(value) } == String(value))
        }
        let values: [UInt16] = [0, 1, 0x0a0b, 0x1301, 0xc02f, .max]
        let list = BufferWriter.string(capacity: 5 * values.count) { text in
            text.append(values, separator: ",") { $0.appendHex($1) }
        }
        #expect(list == "0000,0001,0a0b,1301,c02f,ffff")
        #expect(BufferWriter.string(capacity: 8) { $0.append([UInt8](), separator: ",") { $0.append($1) } } == "")
    }

    @Test("Text of any kind, also when it is not stored as UTF-8")
    func text() {
        let bridged = NSString(string: "Zürich, 東京") as String
        #expect(BufferWriter.string(capacity: 40) { $0.append("a, "); $0.append(bridged) } == "a, Zürich, 東京")
    }

    @Test("Base64 matches Foundation for every remainder")
    func base64() {
        for count in 0...50 {
            let data = Data((0..<count).map { UInt8(truncatingIfNeeded: $0 * 91 + 200) })
            let text = BufferWriter.string(capacity: 80) { text in data.withUnsafeBytes { text.appendBase64($0) } }
            #expect(text == data.base64EncodedString())
        }
    }

    @Test("Hashes of known texts")
    func hashes() {
        #expect(BufferWriter.md5(capacity: 3) { $0.append("abc") } == "900150983cd24fb0d6963f7d28e17f72")
        #expect(BufferWriter.md5(capacity: 0) { _ in } == "d41d8cd98f00b204e9800998ecf8427e")
        #expect(BufferWriter.string(capacity: 12) { $0.appendSHA256Prefix(capacity: 3) { $0.append("abc") } } == "ba7816bf8f01")
    }
}
