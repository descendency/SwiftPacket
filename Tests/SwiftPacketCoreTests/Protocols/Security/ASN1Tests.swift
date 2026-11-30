import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("ASN.1 DER reader")
struct ASN1Tests {
    @Test("ASN.1 timeValue rejects Unicode digits without trapping, plus invalid dates & garbage")
    func asn1TimeSafety() throws {
        func derElement(tag: UInt8, text: String) -> Data {
            let content = Data(text.utf8)
            return Data([tag, UInt8(content.count)]) + content
        }
        // Arabic-Indic digits: previously caused a force-unwrap crash on Int(...)!
        let unicodeUTC = try ASN1Element.parse(derElement(tag: 23, text: "٢٦٠٧٠٨١٠١٨٥١Z"))
        #expect(unicodeUTC.timeValue == nil)
        let unicodeGen = try ASN1Element.parse(derElement(tag: 24, text: "٢٠٢٦٠٧٠٨١٠١٨٥١Z"))
        #expect(unicodeGen.timeValue == nil)

        // Trailing garbage before 'Z' must be rejected.
        let garbageUTC = try ASN1Element.parse(derElement(tag: 23, text: "260708101851XYZ"))
        #expect(garbageUTC.timeValue == nil)

        // Invalid calendar date (Feb 30) must not roll over to Mar 2.
        let feb30 = try ASN1Element.parse(derElement(tag: 23, text: "260230120000Z"))
        #expect(feb30.timeValue == nil)

        // Valid GeneralizedTime with fractional seconds still parses.
        let validGen = try ASN1Element.parse(derElement(tag: 24, text: "20260708101851.5Z"))
        #expect(validGen.timeValue != nil)

        // Unterminated high-tag number (>9 continuation octets) throws malformed.
        let badHighTag = Data([0x1F] + [UInt8](repeating: 0x81, count: 12) + [0x00])
        #expect(throws: DecodingError.self) {
            _ = try ASN1Element.parse(badHighTag)
        }
    }
}
