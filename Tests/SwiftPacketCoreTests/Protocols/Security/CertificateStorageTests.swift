import Foundation
import SwiftPacketTestSupport
import Testing
@testable import SwiftPacketCore

@Suite("Certificate storage")
struct CertificateStorageTests {
    @Test("Equal and distinct distinguished names preserve their own values")
    func distinguishedNames() throws {
        for name in ["leaf.test", "leaf.tess", "ca.test"] {
            let issuer = X509Fixtures.der(0x0C, Array(name.utf8))
            let certificate = try X509Certificate(der: X509Fixtures.certificate(issuerCommonName: issuer))
            #expect(certificate.issuer.commonName == name)
            #expect(certificate.subject.commonName == "leaf.test")
        }
    }

    @Test("Only complete object identifiers match shared strings")
    func identifiers() throws {
        let cases: [([UInt8], String)] = [
            ([42, 134, 72, 206, 61, 4, 1], "1.2.840.10045.4.1"),
            ([42, 134, 72, 206, 61, 2, 1], "1.2.840.10045.2.1"),
            ([42, 134, 72, 206, 61, 4, 3, 2], "1.2.840.10045.4.3.2"),
            ([43, 6, 1, 5, 5, 7, 3, 1], "1.3.6.1.5.5.7.3.1"),
            ([43, 6, 1, 5, 5, 7, 3, 2], "1.3.6.1.5.5.7.3.2"),
            ([42, 134, 72, 134, 247, 13, 1, 1, 1], "1.2.840.113549.1.1.1"),
        ]
        func decode(_ raw: [UInt8]) throws -> String? {
            try ASN1Element.parse(Data(X509Fixtures.der(6, raw))).oidValue
        }
        for (raw, value) in cases {
            #expect(try decode(raw) == value)
            #expect(try decode(raw + [129, 0]) == value + ".128")
            #expect(try decode(raw + [129]) == nil)
            #expect(try decode(Array(raw.dropLast())) == String(value.dropLast(2)))
        }
    }
}
