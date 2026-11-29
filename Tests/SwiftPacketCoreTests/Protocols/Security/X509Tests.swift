import Foundation
import Testing

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("X.509 certificate parsing")
struct X509Tests {

    // An ECDSA P-256 certificate with a *named* curve (v1, no extensions).
    static let ecCertificate = Data(base64Encoded: """
        MIIBaTCCAQ4CCQC/+nmVUauxXDAKBggqhkjOPQQDAjA8MRkwFwYDVQQKDBBTd2lmdFBhY2tldCBUZXN0MR8wHQYDVQQDDBZl\
        Yy5zd2lmdHBhY2tldC5leGFtcGxlMB4XDTI2MDcwODEwMTkyMloXDTI3MDcwODEwMTkyMlowPDEZMBcGA1UECgwQU3dpZnRQ\
        YWNrZXQgVGVzdDEfMB0GA1UEAwwWZWMuc3dpZnRwYWNrZXQuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBpl\
        F3ODE10SV1tsIK9t2DSgmejdGHZjlNH/pnt9yY/ix3VpPp0bRVp7E/m3tEOTpKNQPIdUgx4MiHwgISiIWmAwCgYIKoZIzj0E\
        AwIDSQAwRgIhAKj+HKsxEuYivQ+u8YJ05y+PF9xqleB/5XrX0E8NsOk7AiEArwZfW2beNnNd3jVFQeTBBTve9put2feA2L+n\
        Uoez92E=
        """)!

    // The same key type but with *explicit* curve parameters, so the curve
    // (and thus the key size) is not nameable. SHA-1 fingerprint verified
    // against `openssl x509 -fingerprint -sha1`.
    static let ecExplicitCertificate = Data(base64Encoded: """
        MIICXDCCAgICCQD6vR//n1pHhjAKBggqhkjOPQQDAjA8MRkwFwYDVQQKDBBTd2lmdFBhY2tldCBUZXN0MR8wHQYDVQQDDBZl\
        Yy5zd2lmdHBhY2tldC5leGFtcGxlMB4XDTI2MDcwODEwMTkwN1oXDTI3MDcwODEwMTkwN1owPDEZMBcGA1UECgwQU3dpZnRQ\
        YWNrZXQgVGVzdDEfMB0GA1UEAwwWZWMuc3dpZnRwYWNrZXQuZXhhbXBsZTCCAUswggEDBgcqhkjOPQIBMIH3AgEBMCwGByqG\
        SM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP///////////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP//////////\
        /////AQgWsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH\
        +Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////\
        ////vOb6racXnoTzucrC/GMlUQIBAQNCAASkaRs0iVddprwZhq9xQIyFkmr/fdNonK0XEMOKK9VxITl5OLrNddJGFPS2iXVh\
        GQRdLBZwehT4lXVgonnfaT0kMAoGCCqGSM49BAMCA0gAMEUCIF7DazwNENe3/xCLdbinvJPl+8H80Sa7cwCA/VAQ+XQJAiEA\
        vmUyVXCQfAZXtBK3uBHiJ5gzhNs+UKrg8EXIR6nCnZQ=
        """)!

    @Test("a real RSA certificate parses: names, validity, serial, key")
    func rsaCertificate() throws {
        let cert = try X509Certificate(der: X509Fixtures.rsaCertificate)

        #expect(cert.version == 3)
        #expect(cert.serialNumberHex == "fa237774616b2a38")

        #expect(cert.subject.commonName == "test.swiftpacket.example")
        #expect(cert.subject.organization == "SwiftPacket Test")
        #expect(cert.subject.organizationalUnit == "Engineering")
        #expect(cert.subject.country == "US")
        #expect(cert.subject.stateOrProvince == "California")
        #expect(cert.subject.locality == "San Francisco")
        #expect(cert.isSelfIssued)
        #expect(cert.subject.description.hasPrefix("C=US, ST=California"))

        #expect(cert.signatureAlgorithm == "sha256WithRSAEncryption")
        #expect(cert.publicKeyAlgorithm == "rsaEncryption")
        #expect(cert.publicKeyBits == 2048)

        // Validity: 2026-07-08 10:18:51Z ... 2027-07-08 10:18:51Z.
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let notBefore = calendar.dateComponents(
            [.year, .month, .day, .hour, .minute, .second], from: cert.notBefore)
        #expect(notBefore.year == 2026 && notBefore.month == 7 && notBefore.day == 8)
        #expect(notBefore.hour == 10 && notBefore.minute == 18 && notBefore.second == 51)
        #expect(cert.isValid(at: cert.notBefore.addingTimeInterval(86400)))
        #expect(!cert.isValid(at: cert.notAfter.addingTimeInterval(1)))
    }

    @Test("subject alternative names and basic constraints decode")
    func extensions() throws {
        let cert = try X509Certificate(der: X509Fixtures.rsaCertificate)

        #expect(cert.subjectAlternativeNames == [
            .dns("test.swiftpacket.example"),
            .dns("*.alt.swiftpacket.example"),
            .ipv4(IPv4Address(rawValue: 0xC000_0207)),
        ])
        #expect(cert.subjectAlternativeNames.map(\.value).contains("192.0.2.7"))
        #expect(cert.isCA == true)
    }

    @Test("fingerprints match OpenSSL's")
    func fingerprints() throws {
        let rsa = try X509Certificate(der: X509Fixtures.rsaCertificate)
        #expect(rsa.sha256Fingerprint
            == "565f110bb6343560d009074984bd5daa936d9c744e25e25469255c2980fdfd22")

        let ec = try X509Certificate(der: Self.ecExplicitCertificate)
        #expect(ec.sha1Fingerprint == "484fcd186f2b436da1e6ff6774e3b9f42882675d")
    }

    @Test("a v1 ECDSA certificate with a named curve parses")
    func ecCertificate() throws {
        let cert = try X509Certificate(der: Self.ecCertificate)

        #expect(cert.version == 1)
        #expect(cert.subject.commonName == "ec.swiftpacket.example")
        #expect(cert.signatureAlgorithm == "ecdsa-with-SHA256")
        #expect(cert.publicKeyAlgorithm == "ecPublicKey")
        #expect(cert.publicKeyBits == 256)
        #expect(cert.subjectAlternativeNames.isEmpty)
        #expect(cert.isCA == nil)  // no basicConstraints extension at all
    }

    @Test("explicit (unnamed) curve parameters degrade to a nil key size")
    func ecExplicitParameters() throws {
        let cert = try X509Certificate(der: Self.ecExplicitCertificate)
        #expect(cert.publicKeyAlgorithm == "ecPublicKey")
        #expect(cert.publicKeyBits == nil)
        #expect(cert.subject.commonName == "ec.swiftpacket.example")
    }

    @Test("garbage and truncations throw, never trap")
    func robustness() {
        #expect(throws: (any Error).self) {
            _ = try X509Certificate(der: Data([0x30, 0x03, 0x02, 0x01]))
        }
        #expect(throws: (any Error).self) {
            _ = try X509Certificate(der: Data())
        }
        // Every truncation of a real certificate must fail cleanly or parse.
        for length in stride(from: 0, to: X509Fixtures.rsaCertificate.count, by: 37) {
            _ = try? X509Certificate(der: X509Fixtures.rsaCertificate.prefix(length))
        }
        // Single-byte corruptions must never trap.
        var corrupt = X509Fixtures.rsaCertificate
        for index in stride(from: 0, to: corrupt.count, by: 11) {
            let original = corrupt[corrupt.startIndex + index]
            corrupt[corrupt.startIndex + index] = original ^ 0xFF
            _ = try? X509Certificate(der: corrupt)
            corrupt[corrupt.startIndex + index] = original
        }
    }

    @Test("X.509 parses KeyUsage, ExtendedKeyUsage, SKI, AKI, and basicConstraints pathLen")
    func x509Extensions() throws {
        func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
            if content.count < 128 {
                return [tag, UInt8(content.count)] + content
            }
            return [tag, 0x81, UInt8(content.count)] + content
        }
        func derExt(_ oidBytes: [UInt8], value: [UInt8]) -> [UInt8] {
            der(0x30, der(0x06, oidBytes) + der(0x04, value))
        }

        // OIDs: SKI 2.5.29.14, KU 2.5.29.15, BC 2.5.29.19, AKI 2.5.29.35, EKU 2.5.29.37
        let skiExt = derExt([0x55, 0x1D, 0x0E], value: der(0x04, [0xAA, 0xBB, 0xCC, 0xDD]))
        // KeyUsage: digitalSignature (bit 0 = 0x80) | keyCertSign (bit 5 = 0x04)
        let kuExt = derExt([0x55, 0x1D, 0x0F], value: der(0x03, [0x02, 0x84]))
        // BasicConstraints: CA=TRUE, pathLen=2
        let bcExt = derExt([0x55, 0x1D, 0x13], value: der(0x30, der(0x01, [0xFF]) + der(0x02, [0x02])))
        // AKI: [0] keyIdentifier = 0x11223344
        let akiExt = derExt([0x55, 0x1D, 0x23], value: der(0x30, der(0x80, [0x11, 0x22, 0x33, 0x44])))
        // EKU: serverAuth (1.3.6.1.5.5.7.3.1)
        let ekuExt = derExt(
            [0x55, 0x1D, 0x25],
            value: der(0x30, der(0x06, [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])))

        let sha256RSA = der(0x30, der(0x06, [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]))
        let name = der(0x30, der(0x31, der(0x30, der(0x06, [0x55, 0x04, 0x03]) + der(0x0C, Array("ca.test".utf8)))))
        let validity = der(
            0x30,
            der(0x17, Array("260101000000Z".utf8)) + der(0x17, Array("270101000000Z".utf8)))
        let spki = der(0x30, der(0x30, der(0x06, [0x2B, 0x65, 0x70])) + der(0x03, [0x00, 0x01, 0x02]))
        let extsWrapper = der(0xA3, der(0x30, skiExt + kuExt + bcExt + akiExt + ekuExt))

        let tbs = der(
            0x30,
            der(0xA0, der(0x02, [0x02])) + der(0x02, [0x01]) + sha256RSA + name + validity + name
                + spki + extsWrapper)
        let certDER = Data(der(0x30, tbs + sha256RSA + der(0x03, [0x00, 0x00])))

        let cert = try X509Certificate(der: certDER)
        #expect(cert.isCA == true)
        #expect(cert.basicConstraintsPathLength == 2)
        #expect(cert.keyUsage == [.digitalSignature, .keyCertSign])
        #expect(cert.extendedKeyUsage == ["1.3.6.1.5.5.7.3.1"])
        #expect(cert.subjectKeyIdentifier == Data([0xAA, 0xBB, 0xCC, 0xDD]))
        #expect(cert.authorityKeyIdentifier == Data([0x11, 0x22, 0x33, 0x44]))
    }
}
