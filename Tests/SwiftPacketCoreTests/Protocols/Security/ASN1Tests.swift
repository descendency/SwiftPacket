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

    @Test("times follow the proleptic Gregorian calendar", arguments: [
        ("00010101000000Z", -62_135_596_800.0),
        ("15000301000000Z", -14_826_672_000),
        ("16000229120000Z", -11_670_955_200),
        ("19700101000000Z", 0),
        ("20000229235959Z", 951_868_799),
        ("20240301000000Z", 1_709_251_200),
        ("99991231235959Z", 253_402_300_799),
    ])
    func generalizedTimes(text: String, seconds: Double) throws {
        let element = try ASN1Element.parse(Data([24, UInt8(text.utf8.count)]) + Data(text.utf8))
        #expect(element.timeValue?.timeIntervalSince1970 == seconds)
    }

    @Test("days that a month does not have are rejected", arguments: [
        "20260229000000Z", "19000229000000Z", "20260431000000Z", "20260100000000Z", "20261301000000Z",
    ])
    func invalidDays(text: String) throws {
        let element = try ASN1Element.parse(Data([24, UInt8(text.utf8.count)]) + Data(text.utf8))
        #expect(element.timeValue == nil)
    }

    @Test("OID components of up to 128 bits are printed in full")
    func largeOIDComponents() throws {
        func oid(_ content: [UInt8]) throws -> String? {
            try ASN1Element.parse(Data([6, UInt8(content.count)] + content)).oidValue
        }
        // 2.25 (UUID arc) followed by 2^127, then by 2^128 - 1, then by 5.
        let power: [UInt8] = [0x82] + [UInt8](repeating: 0x80, count: 17) + [0x00]
        let largest: [UInt8] = [0x83] + [UInt8](repeating: 0xFF, count: 17) + [0x7F]
        #expect(try oid([0x69] + power) == "2.25.170141183460469231731687303715884105728")
        #expect(try oid([0x69] + largest + [5]) == "2.25.340282366920938463463374607431768211455.5")
        #expect(try oid([0x69, 0x81] + [UInt8](repeating: 0x80, count: 30) + [0]) == nil)
        #expect(try oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]) == "1.2.840.113549")
        #expect(try oid([0x55, 0x84]) == nil)  // ends inside a component
    }
}
