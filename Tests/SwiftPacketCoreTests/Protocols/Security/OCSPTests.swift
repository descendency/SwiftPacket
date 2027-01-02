import Foundation
import Testing
import SwiftPacketTestSupport
@testable import SwiftPacketCore

/// The messages were written by the `cryptography` package of Python.
@Suite("OCSP")
struct OCSPTests {
    static let request = hexBytes(
        """
        306f306d304630443042300906052b0e03021a05000414bf7052c8b9c0f760c89123e099815eb2c03942260414e550d84816
        451799dcd9a2123ad2fad309075f870209008f00112233445566a2233021301f06092b060105050730010204120410303132
        33343536373839616263646566
        """)
    static let good = hexBytes(
        """
        3082026a0a0100a08202633082025f06092b0601050507300101048202503082024c3081d8a11430123110300e0603550403
        0c0754657374204341180f32303237303130323037353431375a308189308186305e300d0609608648016503040201050004
        208048479c84625e7fde383cf9d59c450e415dae47be9d15c3f75bb6dc57aeb5620420c35424f3e9728ee8dabffadc75f9f6
        5156427e4aea388c973ca9d88da21cc2e60209008f001122334455668000180f32303234303130323132303030305aa01118
        0f32303234303130393132303030305aa1233021301f06092b06010505073001020412041030313233343536373839616263
        646566300a06082a8648ce3d0403020347003044022028b3549c967c8a6d3205055cf16ea69bb4c8375600587bbf2a09c65f
        156559e0022074b0ac931176218f9cdfa34ed663b5e04031956036475c7661842c0c3f598d90a08201183082011430820110
        3081b7a003020102020101300a06082a8648ce3d04030230123110300e06035504030c0754657374204341301e170d323430
        3130313132303030305a170d3234303133303132303030305a30123110300e06035504030c07546573742043413059301306
        072a8648ce3d020106082a8648ce3d0301070342000426efcebd0ee9e34a669187e18b3a9122b2f733945b649cc9f9f921e9
        f9dad81290238bde9cc7bb330d150c67704dd25ae7055205744b6f31bf4070745872d0e6300a06082a8648ce3d0403020348
        00304502200b19e2dcfae9fdfad9aeb53bf2ac772737b9d36a74dafcf4584695339757f1a102210081669c08bc17bb65b63c
        e7808b150a4b0d83f560cb57276555e97ad06d5a4bd4
        """)
    static let revoked = hexBytes(
        """
        308201040a0100a081fe3081fb06092b06010505073001010481ed3081ea308192a2160414e550d84816451799dcd9a2123a
        d2fad309075f87180f32303237303130323037353431375a30673065303a300906052b0e03021a05000414bf7052c8b9c0f7
        60c89123e099815eb2c03942260414e550d84816451799dcd9a2123ad2fad309075f87020105a116180f3230323430313031
        3132303030305aa0030a0101180f32303234303130323132303030305a300a06082a8648ce3d04030203470030440220544f
        1d0a8da99775b1a5d3654d3d09add27c6a1662a4c55f5bd3117444cd4ffb02202eb667a01df93c2617190984e717fb44f806
        38d49b466462fba46ec14ba559f8
        """)
    private static let path = "MG8wbTBGMEQwQjAJBgUrDgMCGgUABBS/cFLIucD3YMiRI+CZgV6ywDlCJgQU5VDYSBZFF5nc2aISOtL60wkHX4cCCQCPABEiM0RVZqIjMCEwHwYJKwYBBQUHMAECBBIEEDAxMjM0NTY3ODlhYmNkZWY="

    private static let noon = Date(timeIntervalSince1970: 1_704_110_400)  // 2024-01-01 12:00 UTC
    private static func day(_ day: Int) -> Date { noon.addingTimeInterval(Double(day - 1) * 86_400) }

    @Test("a request names the certificate by its issuer and number")
    func request() throws {
        let request = try #require(OCSPRequest(der: Self.request))
        let id = try #require(request.certificates.first)
        #expect(request.certificates.count == 1)
        #expect(id.hashAlgorithm == "sha1")
        #expect(LowercaseHex.string(id.issuerNameHash) == "bf7052c8b9c0f760c89123e099815eb2c0394226")
        #expect(LowercaseHex.string(id.issuerKeyHash) == "e550d84816451799dcd9a2123ad2fad309075f87")
        #expect(id.serialNumberHex == "8f00112233445566")
        #expect(request.nonce == Data("0123456789abcdef".utf8))
        #expect(!request.isSigned)
        #expect(request.requestor == nil)

        // The same request with a requestorName, CN=client.
        let name = hexBytes("a115a4133011310f300d06035504030c06") + Data("client".utf8)
        let named = try #require(OCSPRequest(der: hexBytes("308187308184") + name + Self.request.dropFirst(4)))
        #expect(named.requestor == "CN=client")
        #expect(named.certificates == request.certificates && named.nonce == request.nonce)
    }

    @Test("a GET has the request in its path, with slashes escaped or not")
    func path() throws {
        let request = try #require(OCSPRequest(der: Self.request))
        let escaped = Self.path.replacingOccurrences(of: "/", with: "%2F").replacingOccurrences(of: "=", with: "%3D")
        for path in [
            "/" + Self.path, "/" + escaped, "//" + Self.path, "/Main/ocsp/" + escaped,
            "http://ocsp.example.test/" + escaped, "/" + Self.path.replacingOccurrences(of: "=", with: ""),
        ] {
            #expect(OCSPRequest(path: path) == request, "\(path)")
        }
        for path in ["", "/", "/M", "/index.html", "/" + String(Self.path.dropLast(8)), Self.path, "/" + String(repeating: "/M", count: 500)] {
            #expect(OCSPRequest(path: path) == nil, "\(path)")
        }
    }

    @Test("an answer that the certificate is good")
    func good() throws {
        let response = try #require(OCSPResponse(der: Self.good))
        let answer = try #require(response.answers.first)
        #expect(response.status == 0 && response.statusName == "successful" && response.answers.count == 1)
        #expect(response.responder == .name("CN=Test CA"))
        #expect(response.nonce == Data("0123456789abcdef".utf8))
        #expect(response.signatureAlgorithmOID == "1.2.840.10045.4.3.2")
        #expect(try response.certificates.map { try X509Certificate(der: $0).subject.commonName } == ["Test CA"])
        #expect(answer.certificate.hashAlgorithm == "sha256" && answer.certificate.issuerKeyHash.count == 32)
        #expect(answer.certificate.serialNumberHex == "8f00112233445566")
        #expect(answer.status == .good)
        #expect(answer.thisUpdate == Self.day(2) && answer.nextUpdate == Self.day(9))
    }

    @Test("an answer that the certificate was revoked")
    func revoked() throws {
        let response = try #require(OCSPResponse(der: Self.revoked))
        #expect(response.answers.first?.status == .revoked(at: Self.day(1), reason: 1))
        #expect(OCSPResponse.reasonName(1) == "keyCompromise" && OCSPResponse.reasonName(7) == "unknown-7")
        #expect(response.answers.first?.nextUpdate == nil)
        #expect(response.nonce == nil && response.certificates.isEmpty)
        guard case .keyHash(let hash) = response.responder else { return #expect(Bool(false)) }
        #expect(LowercaseHex.string(hash) == "e550d84816451799dcd9a2123ad2fad309075f87")
    }

    @Test("a failure has only a status")
    func failure() {
        let response = OCSPResponse(der: hexBytes("30030a0103"))
        #expect(response?.statusName == "tryLater" && response?.answers.isEmpty == true)
        // Success without an answer, a status of two bytes, and bytes behind the message.
        for bytes in ["30030a0100", "30040a020003", "30030a010300", "3000", ""] { #expect(OCSPResponse(der: hexBytes(bytes)) == nil) }
    }

    @Test("messages that are cut off or changed never trap")
    func hostile() {
        for message in [Self.request, Self.good, Self.revoked] {
            for count in 0..<message.count {
                #expect(OCSPRequest(der: message.prefix(count)) == nil)
                #expect(OCSPResponse(der: message.prefix(count)) == nil)
                for value: UInt8 in [0, 0x7F, 0x80, 0xFF] {
                    var changed = message
                    changed[count] = value
                    _ = OCSPRequest(der: changed)
                    _ = OCSPResponse(der: changed)
                }
            }
        }
        // A slice does not start at zero.
        #expect(OCSPResponse(der: (Data([1, 2, 3]) + Self.good).dropFirst(3)) == OCSPResponse(der: Self.good))
    }

    @Test("values survive JSON")
    func codable() throws {
        let response = try #require(OCSPResponse(der: Self.revoked))
        #expect(try JSONDecoder().decode(OCSPResponse.self, from: JSONEncoder().encode(response)) == response)
    }
}
