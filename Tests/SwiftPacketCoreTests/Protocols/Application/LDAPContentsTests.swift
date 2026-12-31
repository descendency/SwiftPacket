import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// The messages come from the LDAP classes of Scapy 2.6.
@Suite("LDAP contents")
struct LDAPContentsTests {
    @Test("A search with a filter of every kind of list and a control")
    func search() throws {
        let message = try #require(LDAPMessage.parse(hexBytes(
            """
            30819e020107636d040a64633d6578616d706c650a01020a010002010a020105010100a04aa315040b6f626a656374436c61737304067065
            72736f6ea211a40f0402636e3009800161810162820163a114a5080403756964040135a6080403756964040139a40804046d61696c300030
            040402636ea02a30280416312e322e3834302e3131333535362e312e342e333139010101040b300902016404046e657874
            """)))
        guard case .search(let search)? = message.body else { throw DecodingError.malformed("not a search") }
        #expect(search.base == "dc=example" && search.scope == .subtree && search.sizeLimit == 10 && search.timeLimit == 5)
        #expect(!search.typesOnly && search.attributes == ["cn"])
        #expect(search.filter.description == "(&(objectClass=person)(!(cn=a*b*c))(|(uid>=5)(uid<=9))(mail=*))")
        let control = try #require(message.controls.first)
        #expect(control.name == "paged-results" && control.isCritical)
        #expect(control.content == .pagedResults(size: 100, cookie: Data("next".utf8)))
    }

    @Test("An entry and the result")
    func results() throws {
        guard case .entry(let name, let attributes)? = LDAPMessage.parse(hexBytes("30260201076421040f636e3d612c64633d6578616d706c65300e300c0402636e3106040161040162"))?.body
        else { throw DecodingError.malformed("not an entry") }
        #expect(name == "cn=a,dc=example" && attributes.map(\.name) == ["cn"] && attributes.first?.texts == ["a", "b"])
        let result = LDAPMessage.parse(hexBytes("301602010765110a010404000408746f6f206d616e79a300"))?.body?.result
        #expect(result?.code == 4 && result?.name == "sizeLimitExceeded" && result?.message == "too many")
    }

    @Test("A filter escapes special characters and has a limited depth")
    func filters() throws {
        #expect(LDAPFilter.equals("cn", Data("a*(b)".utf8)).description == "(cn=a\\2a\\28b\\29)")
        #expect(LDAPFilter.equals("id", Data([0xff, 0])).description == "(id=\\ff\\00)")
        var bytes = hexBytes("8701 61")
        for _ in 0..<70 {
            let size: [UInt8] = bytes.count < 128 ? [UInt8(bytes.count)] : [0x81, UInt8(bytes.count)]
            bytes = Data([0xa2]) + Data(size) + bytes
        }
        #expect(throws: DecodingError.self) { try LDAPFilter(ASN1Element.parse(bytes)) }
    }

    @Test("Messages under the protection of a Kerberos login")
    func protected() throws {
        let token = hexBytes("0504 06 ff 000c 001c 0000000000000005") + Data(count: 20)
        let message = try #require(SASLProtectedMessage.parse(hexBytes("00000024") + token + [1]))
        #expect(message.bytesConsumed == 40)
        #expect(GSSWrapToken(message.token)?.isSealed == true)
        #expect(SASLProtectedMessage.parse(hexBytes("00000024") + token.dropLast()) == nil)
    }
}
