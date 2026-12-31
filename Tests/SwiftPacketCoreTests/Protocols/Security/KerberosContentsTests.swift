import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// The messages come from the Kerberos classes of Scapy 2.6.
@Suite("Kerberos contents")
struct KerberosContentsTests {
    private func contents(_ hex: String) throws -> KerberosContents {
        try #require(KerberosMessage.parse(hexBytes(hex))?.contents)
    }

    @Test("A login request with all its fields")
    func request() throws {
        guard case .request(let request) = try contents(
            """
            6a82013a30820136a103020105a20302010aa330302e3019a103020102a2120410300ea003020112a207040570726f6f663011a104020200
            80a20904073005a0030101ffa481f73081f4a00703050040810010a1123010a003020101a10930071b05616c696365a20e1b0c4558414d50
            4c452e54455354a321301fa003020102a11830161b066b72627467741b0c4558414d504c452e54455354a511180f32303337303931333032
            343830355aa611180f32303236313233313231343230385aa706020412345678a80930070201120202ff79a911300f300da003020102a106
            04040a010001ab56305461523050a003020105a10e1b0c4558414d504c452e54455354a221301fa003020102a11830161b066b7262746774
            1b0c4558414d504c452e54455354a3163014a003020112a103020103a20804067469636b6574
            """)
        else { throw DecodingError.malformed("not a request") }
        #expect(request.client?.description == "alice" && request.client?.type == 1)
        #expect(request.service?.parts == ["krbtgt", "EXAMPLE.TEST"] && request.realm == "EXAMPLE.TEST")
        #expect(request.options.names == ["forwardable", "renewable", "canonicalize", "renewable-ok"])
        #expect(request.until == "20370913024805Z" && request.nonce == 0x1234_5678)
        #expect(request.encryptionTypes == [18, -135])
        #expect(request.addresses.map(\.description) == ["10.1.0.1"])
        #expect(request.additionalTickets.first?.encrypted.keyVersion == 3)
        #expect(request.preauthentication.map(\.name) == ["enc-timestamp", "pac-request"])
        guard case .encrypted(let proof) = request.preauthentication[0].content else { throw DecodingError.malformed("no proof") }
        #expect(proof.encryptionType == 18 && proof.data == Data("proof".utf8))
        #expect(request.preauthentication[1].content == .wantsAuthorizationData(true))
    }

    @Test("The reply, a request to a service, and an error")
    func answers() throws {
        guard case .reply(let reply) = try contents(
            """
            6b81c83081c5a003020105a10302010ba22f302d302ba103020113a22404223020301ea003020112a1131b114558414d504c452e54455354
            616c696365a2020400a30e1b0c4558414d504c452e54455354a4123010a003020101a10930071b05616c696365a55461523050a003020105
            a10e1b0c4558414d504c452e54455354a221301fa003020102a11830161b066b72627467741b0c4558414d504c452e54455354a3163014a0
            03020112a103020103a20804067469636b6574a60e300ca003020117a20504036f776e
            """)
        else { throw DecodingError.malformed("not a reply") }
        #expect(reply.client.parts == ["alice"] && reply.encrypted.encryptionType == 23 && reply.encrypted.keyVersion == nil)
        #expect(reply.ticket.service.description == "krbtgt/EXAMPLE.TEST" && reply.ticket.encrypted.data == Data("ticket".utf8))
        #expect(reply.preauthentication.first?.content == .hints([.init(encryptionType: 18, salt: "EXAMPLE.TESTalice")]))

        let bytes = hexBytes(
            """
            6e7c307aa003020105a10302010ea20703050020000000a35461523050a003020105a10e1b0c4558414d504c452e54455354a221301fa003
            020102a11830161b066b72627467741b0c4558414d504c452e54455354a3163014a003020112a103020103a20804067469636b6574a40f30
            0da003020111a206040461757468
            """)
        guard case .application(let service)? = KerberosMessage.parse(bytes)?.contents else {
            throw DecodingError.malformed("not a request to a service")
        }
        #expect(service.isMutual && !service.usesSessionKey && service.authenticator.encryptionType == 17)
        // The form in which SMB and LDAP carry it.
        let token = hexBytes("60 81 8b 06 09 2a864886f712010202 0100") + bytes
        #expect(KerberosMessage.parse(token: token)?.contents == .application(service))
        #expect(KerberosMessage.parse(token: bytes) == nil)

        guard case .failure(let failure) = try contents(
            """
            7e818a308187a003020105a10302011ea411180f32303233313131343232313332305aa503020105a603020119a90e1b0c4558414d504c45
            2e54455354aa21301fa003020102a11830161b066b72627467741b0c4558414d504c452e54455354ab021b00ac27042530233016a1030201
            13a20f040d300b3009a003020111a20204003009a103020102a2020400
            """)
        else { throw DecodingError.malformed("not an error") }
        #expect(failure.code == 25 && failure.serverTime == "20231114221320Z" && failure.client == nil)
        #expect(failure.preauthentication.map(\.content) == [.hints([.init(encryptionType: 17, salt: nil)]), .empty])
    }
}
