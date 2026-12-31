import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Kerberos v5 and LDAP v3")
struct KerberosTests {
    @Test("SP-32 & SP-33: Kerberos v5 AS-REQ and LDAP v3 StartTLS / BindRequest")
    func kerberosAndLDAP() throws {
        func tlv(_ tag: UInt8, _ content: Data) -> Data {
            Data([tag, UInt8(content.count)]) + content
        }
        // Build Kerberos AS-REQ ([APPLICATION 10] SEQUENCE { pvno[1]=5, msg-type[2]=10, req-body[4] })
        let cname = tlv(0xA1, tlv(0x30, tlv(0xA0, tlv(0x02, Data([1]))) + tlv(0xA1, tlv(0x30, tlv(0x1B, Data("jdoe".utf8))))))
        let realm = tlv(0xA2, tlv(0x1B, Data("CORP.LOCAL".utf8)))
        let sname = tlv(0xA3, tlv(0x30, tlv(0xA0, tlv(0x02, Data([2]))) + tlv(0xA1, tlv(0x30, tlv(0x1B, Data("krbtgt".utf8)) + tlv(0x1B, Data("CORP.LOCAL".utf8))))))
        let etypes = tlv(0xA8, tlv(0x30, tlv(0x02, Data([18])) + tlv(0x02, Data([17]))))
        let reqBody = tlv(0xA4, tlv(0x30, cname + realm + sname + etypes))
        let asReq = tlv(0x6A, tlv(0x30, tlv(0xA1, tlv(0x02, Data([5]))) + tlv(0xA2, tlv(0x02, Data([10]))) + reqBody))

        let krb = try #require(KerberosMessage.parse(asReq))
        #expect(krb.version == 5)
        #expect(krb.messageType == .asReq)
        #expect(krb.realm == "CORP.LOCAL")
        #expect(krb.clientName == "jdoe")
        #expect(krb.serviceName == "krbtgt/CORP.LOCAL")
        #expect(krb.encryptionTypes == [18, 17])

        // LDAP StartTLS ExtendedRequest: SEQUENCE { messageID=1, [APPLICATION 23] { [0] "1.3.6.1.4.1.1466.20037" } }
        let startTLS = tlv(
            0x30,
            tlv(0x02, Data([1])) + tlv(0x77, tlv(0x80, Data(LDAPMessage.startTLSOID.utf8))))
        let ldap = try #require(LDAPMessage.parse(startTLS))
        #expect(ldap.messageID == 1)
        #expect(ldap.isStartTLS)
    }

    @Test("a datagram on port 88 decodes and a length before it does not")
    func datagram() throws {
        let error = X509Fixtures.der(
            0x7E,
            X509Fixtures.der(
                0x30, [0xA0, 3, 2, 1, 5, 0xA1, 3, 2, 1, 30, 0xA6, 3, 2, 1, 25]))
        let udp = [0x00, 0x58, 0xC3, 0x50, 0, UInt8(8 + error.count), 0, 0] + error
        let packet = Packet.decode(Data(udp), startingAt: .udp, using: .standard)
        #expect(packet.layer(Kerberos.self)?.message.errorCode == 25)
        #expect(throws: DecodingError.self) { try KerberosDecoder().decode(Data([0, 0, 0, UInt8(error.count)] + error)) }
        #expect(throws: DecodingError.self) { try KerberosDecoder().decode(Data()) }
    }

    @Test("versions too large for Int are rejected without trapping")
    func hugeVersions() {
        let der = X509Fixtures.der
        let huge = der(0x02, [UInt8](repeating: 0xFF, count: 8))
        // pvno is field 1 of the requests and field 0 of everything else.
        for (tag, field) in [(0x6A, 0xA1), (0x6B, 0xA0), (0x6E, 0xA0), (0x7E, 0xA0)] as [(UInt8, UInt8)] {
            let message = der(tag, der(0x30, der(field, huge)))
            #expect(KerberosMessage.parse(Data(message)) == nil)
        }
        let bind = der(0x60, huge + der(0x04, []) + der(0x80, []))
        #expect(LDAPMessage.parse(Data(der(0x30, der(0x02, [1]) + bind))) == nil)
    }
}
