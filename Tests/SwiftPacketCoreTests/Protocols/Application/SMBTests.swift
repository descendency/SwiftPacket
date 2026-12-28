import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("SMB2 and NTLM")
struct SMBTests {
    @Test("SP-31 & SP-34: SMB2 header/Negotiate/SessionSetup/TreeConnect and standalone NTLM")
    func smb2AndNTLM() throws {
        // Build NTLM Type 3 Authenticate (Unicode flag 0x00000001)
        let domainBytes = "CORP".data(using: .utf16LittleEndian)!
        let userBytes = "alice".data(using: .utf16LittleEndian)!
        let wsBytes = "WKSTN1".data(using: .utf16LittleEndian)!
        var ntlm = Data("NTLMSSP\0".utf8)
        ntlm.append(contentsOf: [3, 0, 0, 0])  // Type 3
        let basePayload = 64
        func secBuf(_ len: Int, _ off: Int) -> [UInt8] {
            [UInt8(len & 0xFF), UInt8(len >> 8), UInt8(len & 0xFF), UInt8(len >> 8),
             UInt8(off & 0xFF), UInt8((off >> 8) & 0xFF), 0, 0]
        }
        let domOff = basePayload
        let usrOff = domOff + domainBytes.count
        let wsOff = usrOff + userBytes.count
        ntlm.append(contentsOf: secBuf(0, basePayload))  // LM
        ntlm.append(contentsOf: secBuf(0, basePayload))  // NT
        ntlm.append(contentsOf: secBuf(domainBytes.count, domOff))
        ntlm.append(contentsOf: secBuf(userBytes.count, usrOff))
        ntlm.append(contentsOf: secBuf(wsBytes.count, wsOff))
        ntlm.append(contentsOf: secBuf(0, basePayload))  // SessionKey
        ntlm.append(contentsOf: [0x01, 0x00, 0x00, 0x00])  // flags: UNICODE
        ntlm.append(domainBytes)
        ntlm.append(userBytes)
        ntlm.append(wsBytes)

        guard case let .authenticate(dom, usr, ws, _, _, _) = NTLMMessage.parse(ntlm) else {
            Issue.record("Expected NTLM Type 3"); return
        }
        #expect(dom == "CORP" && usr == "alice" && ws == "WKSTN1")

        // Embed NTLM inside an SMB2 SESSION_SETUP request with 4-byte NetBIOS header
        var smb = Data([0xFE, 0x53, 0x4D, 0x42])  // magic
        smb.append(contentsOf: [64, 0])  // structSize=64
        smb.append(contentsOf: [1, 0])   // creditCharge
        smb.append(contentsOf: [0, 0, 0, 0])  // status
        smb.append(contentsOf: [1, 0])   // command = SESSION_SETUP (1)
        smb.append(contentsOf: [1, 0])   // credits
        smb.append(contentsOf: [0, 0, 0, 0])  // flags (request)
        smb.append(contentsOf: [0, 0, 0, 0])  // nextCommand
        smb.append(contentsOf: [7, 0, 0, 0, 0, 0, 0, 0])  // messageID=7
        smb.append(contentsOf: [0, 0, 0, 0])  // reserved
        smb.append(contentsOf: [0, 0, 0, 0])  // treeID
        smb.append(contentsOf: [0x11, 0, 0, 0, 0, 0, 0, 0])  // sessionID=0x11
        smb.append(Data(repeating: 0, count: 16))  // signature
        // SESSION_SETUP request body: 24 bytes fixed + security buffer at offset 88
        var body = Data([25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        body.append(contentsOf: [88, 0, UInt8(ntlm.count & 0xFF), UInt8(ntlm.count >> 8)])
        body.append(Data(repeating: 0, count: 8))  // previousSessionId
        smb.append(body)
        smb.append(ntlm)

        let netbios = Data([0x00, 0x00, UInt8(smb.count >> 8), UInt8(smb.count & 0xFF)]) + smb
        #expect(SMB2Message.looksLikeSMB2(netbios))
        let parsedSMB = try #require(SMB2Message.parse(netbios))
        #expect(parsedSMB.command == .sessionSetup)
        #expect(parsedSMB.messageID == 7)
        if case let .sessionSetup(_, embeddedNTLM) = parsedSMB.body {
            #expect(embeddedNTLM == NTLMMessage.parse(ntlm))
        } else {
            Issue.record("Expected sessionSetup body")
        }
    }

    @Test("an asynchronous message has an AsyncId and no tree id", arguments: [true, false])
    func asyncHeader(isAsync: Bool) throws {
        var message = hexBytes("fe534d42 4000 0100 03010000 0f00 0100")
        message += Data([isAsync ? 3 : 1, 0, 0, 0]) + hexBytes("00000000 0700000000000000")
        message += hexBytes("05000000 78563412 1100000000000000") + Data(count: 16)
        message += hexBytes("0900 0000 00000000")
        let smb = try #require(SMB2Message.parse(message))
        #expect(smb.treeID == (isAsync ? 0 : 0x1234_5678))
        #expect(smb.asyncID == (isAsync ? 0x1234_5678_0000_0005 : nil))
        #expect(smb.sessionID == 0x11)
    }
}
