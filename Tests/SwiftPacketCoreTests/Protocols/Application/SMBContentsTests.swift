import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("SMB connections")
struct SMBConnectionTests {
    private func open(_ fixture: SMBConnectionFixture, key: Data? = nil) -> (SMB2Connection, [SMB2Connection.Packet?]) {
        var connection = SMB2Connection(sessionKeys: [fixture.session: key ?? fixture.key])
        let packets = fixture.packets.enumerated().map { connection.receive($1, fromServer: $0 % 2 == 1) }
        return (connection, packets)
    }
    private func only(_ packet: SMB2Connection.Packet?) throws -> SMB2Connection.Received {
        guard case .messages(let list)? = packet, list.count == 1 else { throw DecodingError.malformed("not one message") }
        return list[0]
    }

    @Test("Each version signs with its own algorithm")
    func signatures() throws {
        for (fixture, algorithm, dialect) in [
            (SMBConnectionFixture.signed302, SMB2Connection.SigningAlgorithm.aesCMAC, 0x0302 as UInt16),
            (.signed311, .aesGMAC, 0x0311),
        ] {
            let (connection, packets) = open(fixture)
            #expect(connection.dialect == dialect && connection.signing == algorithm)
            #expect(try only(packets[0]).protection == .none)
            // The answer to the login is the first with a signature.
            #expect(try only(packets[5]).protection == .signed(algorithm, isValid: true))

            let wrong = open(fixture, key: Data(count: 16)).1
            #expect(try only(wrong[5]).protection == .signed(algorithm, isValid: false))
            var unknown = SMB2Connection()
            let last = fixture.packets.enumerated().map { unknown.receive($1, fromServer: $0 % 2 == 1) }[5]
            #expect(try only(last).protection == .signed(algorithm, isValid: nil))
        }
    }

    @Test("Encrypted messages open with the session key")
    func encryption() throws {
        for (fixture, cipher) in [
            (SMBConnectionFixture.sealed302, SMB2Connection.Cipher.aes128CCM), (.sealed311, .aes256GCM),
        ] {
            let (connection, packets) = open(fixture)
            #expect(connection.cipher == cipher)
            #expect(packets.map { if case .messages? = $0 { true } else { false } } == Array(repeating: true, count: 10))
            let connect = try only(packets[6])
            #expect(connect.protection == .encrypted(cipher))
            #expect(connect.message.contents == .treeConnect(path: #"\\files.example.test\Documents"#))
            guard case .treeConnectReply(let share)? = try only(packets[7]).message.contents else {
                throw DecodingError.malformed("no share")
            }
            #expect(share.kind == .disk && share.maximalAccess == 0x001f_01ff)
            guard case .create(let create)? = try only(packets[8]).message.contents else {
                throw DecodingError.malformed("no create")
            }
            #expect(create.name == #"reports\new.docx"# && create.disposition == .create && !create.isDirectory)
            #expect(open(fixture, key: Data(count: 16)).1[6] == .sealed(sessionID: fixture.session))
        }
    }

    @Test("Both sides of a negotiation and a login")
    func start() throws {
        let packets = open(.signed311).1
        guard case .negotiate(let offer)? = try only(packets[0]).message.contents,
            case .negotiateReply(let answer)? = try only(packets[1]).message.contents
        else { throw DecodingError.malformed("no negotiation") }
        #expect(offer.dialects == [0x0202, 0x0210, 0x0300, 0x0302, 0x0311])
        #expect(offer.contexts.contains(.encryption([4, 3, 2, 1])) && offer.contexts.contains(.serverName("files.example.test")))
        #expect(offer.contexts.contains(.compression(algorithms: [1], chains: false)))
        #expect(answer.dialect == 0x0311 && answer.contexts.contains(.signing([2])))
        #expect(answer.time == Date(timeIntervalSince1970: 1_700_000_000))
        #expect(SPNEGOToken.parse(answer.token) == .offer(mechanisms: ["1.3.6.1.4.1.311.2.2.10"], token: nil))

        guard case .sessionSetup(let token, 0, false)? = try only(packets[2]).message.contents,
            case .offer(_, let first?)? = SPNEGOToken.parse(token), case .negotiate? = NTLMMessage.parse(first),
            case .sessionSetupReply(let reply, let flags)? = try only(packets[5]).message.contents
        else { throw DecodingError.malformed("no login") }
        #expect(flags == [] && SPNEGOToken.parse(reply) == .answer(.accepted, mechanism: nil, token: nil))
    }

    @Test("A client that also speaks SMB 1")
    func old() {
        let names = Data("\u{2}NT LM 0.12\0\u{2}SMB 2.???\0".utf8)
        let packet = hexBytes("ff534d42 72") + Data(count: 27) + Data([0, UInt8(names.count), 0]) + names
        #expect(SMB1Negotiate.parse(packet)?.dialects == ["NT LM 0.12", "SMB 2.???"])
        var connection = SMB2Connection()
        #expect(connection.receive([0, 0, 0, UInt8(packet.count)] + packet, fromServer: false) == .oldNegotiate(SMB1Negotiate(dialects: ["NT LM 0.12", "SMB 2.???"])))
        #expect(SMB1Negotiate.parse(packet.dropLast()) == nil)
    }
}

@Suite("SMB contents")
struct SMBContentsTests {
    private func wide(_ text: String) -> Data { text.data(using: .utf16LittleEndian)! }
    private func message(_ command: UInt8, flags: UInt8 = 0, status: String = "00000000", next: UInt8 = 0, _ body: Data) -> Data {
        hexBytes("fe534d42 4000 0100 \(status)") + Data([command, 0, 1, 0, flags, 0, 0, 0, next, 0, 0, 0]) + Data(count: 40) + body
    }
    private let file = SMB2FileID(persistent: 1, volatile: 2)
    private let fileBytes = hexBytes("0100000000000000 0200000000000000")

    @Test("Create contexts")
    func create() throws {
        let name = wide("a.txt")
        let key = Data(repeating: 5, count: 16)
        // Two entries: a lease of the second version and a wish for an older version.
        var lease = hexBytes("50000000 1000 0400 0000 1800 34000000 52714c73 00000000")
        lease += key
        lease += hexBytes("07000000 04000000")
        lease += Data(count: 8)
        lease += Data(repeating: 6, count: 16)
        lease += hexBytes("0300 0000 00000000")
        let old = hexBytes("00000000 1000 0400 0000 1800 08000000 54577270 00000000 00806c31ca17da01")
        var body = hexBytes("3900 00ff 02000000")
        body += Data(count: 16)
        body += hexBytes("89001200 80000000 07000000 03000000 40100000 7800 0a00 88000000 70000000")
        body += name
        body += Data(count: 6)
        body += lease.prefix(80)
        body += old
        guard case .create(let create)? = SMB2Message.parse(message(5, body))?.contents else {
            throw DecodingError.malformed("no create")
        }
        #expect(create.name == "a.txt" && create.oplock == .lease && create.disposition == .openOrCreate && create.deletesOnClose)
        #expect(create.contexts.first == .lease(key: key, state: [.read, .handle, .write], parentKey: Data(repeating: 6, count: 16), epoch: 3))
        guard case .previousVersion(let time?)? = create.contexts.last else { throw DecodingError.malformed("no version") }
        #expect(abs(time.timeIntervalSince1970 - 1_700_000_000) < 86400)
    }

    @Test("Chained requests, failures and statuses with data")
    func chain() {
        let first = message(0x0d, next: 72, hexBytes("0400 0000 00000000"))
        let messages = SMB2Message.parseAll(first + message(0x0d, flags: 1, status: "220000c0", hexBytes("0900 0000 00000000 00")))
        #expect(messages.map(\.contents) == [.empty, .failure(Data())])
        // A buffer overflow has a normal body.
        let output = hexBytes("0900 4800 02000000 abcd")
        #expect(SMB2Message.parse(message(0x10, flags: 1, status: "05000080", output))?.contents == .output(hexBytes("abcd")))
        #expect(SMB2Message.parse(message(0x10, flags: 1, output.dropLast()))?.contents == nil)
    }

    @Test("Locks and oplock breaks")
    func locks() {
        let lock = hexBytes("3000 0100 00000000") + fileBytes + hexBytes("0a00000000000000 6400000000000000 12000000 00000000")
        #expect(SMB2Message.parse(message(10, lock))?.contents == .lock(file, [SMB2Lock(offset: 10, length: 100, kind: .exclusive, failsImmediately: true)]))
        #expect(SMB2Message.parse(message(18, flags: 1, hexBytes("1800 01 00 00000000") + fileBytes))?.contents == .oplockBreak(file, .levelTwo))
        let key = Data(repeating: 9, count: 16)
        let lease = hexBytes("2c00 0000 01000000") + key + hexBytes("07000000 01000000") + Data(count: 12)
        #expect(SMB2Message.parse(message(18, flags: 1, lease))?.contents == .leaseBreak(key: key, state: .read))
        #expect(SMB2Message.parse(message(18, hexBytes("2400 0000 00000000") + key + hexBytes("01000000") + Data(count: 8)))?.contents == .leaseBreak(key: key, state: .read))
    }

    @Test("Information about files and volumes")
    func information() {
        let time = hexBytes("00806c31ca17da01")
        let basic = time + Data(count: 24) + hexBytes("20000000 00000000")
        guard case .basic(let values)? = SMB2Information.parse(basic, .init(type: 1, level: 4)) else { return _ = Issue.record("no values") }
        #expect(values.created != nil && values.accessed == nil && values.attributes == 0x20)
        let rename = hexBytes("01") + Data(count: 15) + hexBytes("04000000") + wide("ab")
        #expect(SMB2Information.parse(rename, .init(type: 1, level: 10)) == .rename(to: "ab", replaces: true))
        let volume = Data(count: 8) + hexBytes("78563412 04000000 0000") + wide("Da")
        #expect(SMB2Information.parse(volume, .init(type: 2, level: 1)) == .volume(created: nil, serial: 0x1234_5678, label: "Da"))
        let streams = hexBytes("28000000 0e000000 0500000000000000 0000000000000000") + wide("::$DATA") + Data(count: 2)
            + hexBytes("00000000 06000000 0100000000000000 0000000000000000") + wide(":x:")
        #expect(SMB2Information.parse(streams, .init(type: 1, level: 22)) == .streams([("::$DATA", 5), (":x:", 1)]))
        #expect(SMB2Information.parse(basic.dropLast(10), .init(type: 1, level: 4)) == nil)
    }

    @Test("Directory entries and changes")
    func directory() {
        func entry(_ next: String, _ name: String) -> Data {
            var bytes = hexBytes(next + "00000000")
            bytes += Data(count: 32)
            bytes += hexBytes("0500000000000000 0010000000000000 10000000")
            bytes += [UInt8(name.count * 2), 0, 0, 0] as [UInt8]
            bytes += Data(count: 4)
            bytes += hexBytes("0200")
            bytes += wide("S")
            bytes += Data(count: 24)
            bytes += hexBytes("0a00000000000000")
            bytes += wide(name)
            return bytes
        }
        let list = SMB2DirectoryEntry.parse(entry("70000000", "abcd") + entry("00000000", "e"), level: 37)
        #expect(list?.map(\.name) == ["abcd", "e"])
        #expect(list?.first?.isDirectory == true && list?.first?.size == 5 && list?.first?.fileNumber == 10 && list?.first?.shortName == "S")
        let change = hexBytes("00000000 05000000 02000000") + wide("n")
        #expect(SMB2Change.parse(change) == [SMB2Change(action: .renamedTo, name: "n")])
        #expect(SMB2Change.parse(hexBytes("01000000") + change.dropFirst(4)) == nil)
    }

    @Test("Security descriptors")
    func security() throws {
        // Administrators own it, and everyone may read it.
        let owner = hexBytes("01 02 000000000005 20000000 20020000")
        let list = hexBytes("02 00 1c00 0100 0000 00 00 1400 a9001200 01 01 000000000001 00000000")
        let descriptor = try #require(
            WindowsSecurityDescriptor.parse(hexBytes("01 00 0480 14000000 00000000 00000000 24000000") + owner + list))
        #expect(descriptor.owner?.description == "S-1-5-32-544" && descriptor.group == nil && descriptor.auditing == nil)
        #expect(descriptor.access?.map(\.sid?.description) == ["S-1-1-0"] && descriptor.access?.first?.mask == 0x0012_00a9)
    }

    @Test("Control requests")
    func control() {
        let request = hexBytes("0400") + wide(#"\a\b"#) + hexBytes("0000")
        #expect(SMB2ControlData.parse(request, code: 0x0006_0194, isReply: false) == .dfsRequest(maximumVersion: 4, path: #"\a\b"#))
        let strings = wide("\\a\0") + wide("\\s\\b\0")
        let referral = hexBytes("0400 0100 02000000 0400 2200 0000 0000 2c010000 2200 2200 2800") + Data(count: 16) + strings
        guard case .dfsReferral(let answer)? = SMB2ControlData.parse(referral, code: 0x0006_0194, isReply: true) else {
            return _ = Issue.record("no referral")
        }
        #expect(answer.entries.first?.path == #"\a"# && answer.entries.first?.networkAddress == #"\s\b"# && answer.entries.first?.timeToLive == 300)
        let key = Data(repeating: 3, count: 24)
        let copy = key + hexBytes("01000000 00000000 0100000000000000 0200000000000000 03000000 00000000")
        #expect(SMB2ControlData.parse(copy, code: 0x0014_40F2, isReply: false) == .copyChunks(sourceKey: key, [(1, 2, 3)]))
        // The count must not decide how much memory the parser takes.
        #expect(SMB2ControlData.parse(key + hexBytes("ffffffff 00000000"), code: 0x0014_40F2, isReply: false) == nil)
    }

    @Test("Remote procedure calls")
    func calls() throws {
        let bind = hexBytes(
            """
            05000b03 10000000 48000000 01000000 b810b810 00000000 01000000 00000100
            c84f324b7016d30112785a47bf6ee188 03000000 045d888aeb1cc9119fe808002b104860 02000000
            """)
        let message = try #require(DCERPCMessage.parse(bind))
        guard case .bind(let contexts) = message.body else { throw DecodingError.malformed("no bind") }
        #expect(contexts.first?.interface.name == "srvsvc" && contexts.first?.interface.version == 3)
        #expect(contexts.first?.encodings.first?.name == "ndr" && message.callID == 1)
        let request = hexBytes("05000003 10000000 1a000000 02000000 02000000 0000 0f00 abcd")
        #expect(DCERPCMessage.parse(request)?.body == .request(contextID: 0, operation: 15, object: nil, data: hexBytes("abcd")))
        #expect(DCERPCMessage.parse(bind.dropLast()) == nil)
    }
}
