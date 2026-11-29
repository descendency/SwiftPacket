import Foundation
import Testing
@testable import SwiftPacketCore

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
}
