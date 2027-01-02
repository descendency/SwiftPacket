import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("NetBIOS and NCP")
struct NetBIOSTests {
    /// From the example in RFC 1001, section 14.1, which has one letter wrong: `The NetBIOS name`, in the scope `SCOPE.ID.COM`.
    private let example = "FEGIGFCAEOGFHEECEJEPFDCAGOGBGNGF.SCOPE.ID.COM"

    /// The labels of a name whose 16 bytes are given.
    private func name(_ text: String, _ suffix: UInt8) -> Data {
        let bytes = Array(text.utf8) + [UInt8](repeating: 0x20, count: 15 - text.utf8.count) + [suffix]
        return Data([32] + bytes.flatMap { [0x41 + $0 >> 4, 0x41 + $0 & 15] } + [0])
    }

    @Test("Names are decoded")
    func names() throws {
        let name = try #require(NetBIOSName(encoded: example))
        #expect(name.name == "The NetBIOS nam")
        #expect(name.suffix == 0x65)
        #expect(name.scope == "SCOPE.ID.COM")
        #expect(NetBIOSName(encoded: "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")?.description == "*<00>")
        #expect(NetBIOSName(encoded: "ABACFPFPENFDECFCEPFHFDEFFPFPACAB")?.description == "\\x01\\x02__MSBROWSE__\\x02<01>")
        #expect(NetBIOSName(encoded: "www.example.com") == nil)
        #expect(NetBIOSName(encoded: "FEGIGFCAEOGFHEECEJEPFDCAGOGBGNGZ") == nil)
        #expect(NetBIOSName(encoded: "") == nil)
    }

    @Test("A query and an answer on port 137 are messages of DNS")
    func nameService() throws {
        let question = name("FILES", 0x20)
        let answer =
            Data([0x12, 0x34, 0x85, 0x80, 0, 0, 0, 1, 0, 0, 0, 0]) + question
            + Data([0, 0x20, 0, 1, 0, 4, 0x93, 0xE0, 0, 12, 0x60, 0, 10, 0, 0, 5, 0x80, 0, 10, 0, 0, 6])
        #expect(UDPDecoder.nextLayerType(source: 137, destination: 137) == .dns)
        let record = try #require(try DNSDecoder().decodeValue(answer).answers.first)
        #expect(NetBIOSName(encoded: record.name)?.description == "FILES<20>")
        guard case .addresses(let addresses)? = NetBIOSRecord(record) else {
            Issue.record("no addresses")
            return
        }
        #expect(addresses.map(\.address.description) == ["10.0.0.5", "10.0.0.6"])
        #expect(addresses.map(\.nodeType) == ["H", "B"])
        #expect(addresses.map(\.isGroup) == [false, true])
        #expect(NetBIOSRecord.operation(5) == "registration")
        #expect(NetBIOSRecord.operation(3) == "operation-3")
    }

    @Test("The status of a node has all names and the hardware address")
    func nodeStatus() throws {
        var data = Data([2]) + Data("FILES          ".utf8) + Data([0x20, 0x04, 0]) + Data("WORKGROUP      ".utf8) + Data([0, 0x84, 0])
        let short = data
        data += Data([0, 1, 2, 3, 4, 5]) + Data(count: 40)
        guard case .status(let names, let hardware)? = NetBIOSRecord(DNSResourceRecord(name: "", type: 33, rdata: data)) else {
            Issue.record("no status")
            return
        }
        #expect(names.map(\.name.description) == ["FILES<20>", "WORKGROUP<00>"])
        #expect(names.map(\.isGroup) == [false, true])
        #expect(hardware?.description == MACAddress(0, 1, 2, 3, 4, 5).description)
        #expect(NetBIOSRecord(DNSResourceRecord(name: "", type: 33, rdata: short.dropLast())) == nil)
        #expect(NetBIOSRecord(DNSResourceRecord(name: "", type: 1, rdata: data)) == nil)
    }

    /// An announcement of a host for `\MAILSLOT\BROWSE`, as in [MS-BRWS] 2.2.1.
    private var announcement: Data {
        Data([1, 0, 0x60, 0xEA, 0, 0]) + Data("FILES".utf8) + Data(count: 11)
            + Data([6, 1, 0x03, 0x90, 0x80, 0, 0x0F, 1, 0x55, 0xAA]) + Data("File server\0".utf8)
    }
    private func mailslot(_ content: Data) -> Data {
        // The name begins at 69, and the data behind it.
        let offset = 69 + 17
        func little(_ value: Int) -> Data { Data([UInt8(value & 0xFF), UInt8(value >> 8)]) }
        var data = Data([0xFF, 0x53, 0x4D, 0x42, 0x25]) + Data(count: 27) + Data([17])
        data += little(0) + little(content.count) + Data(count: 18) + little(content.count) + little(offset)
        data += Data([3, 0]) + Data([1, 0, 1, 0, 2, 0]) + little(17 + content.count)
        return data + Data("\\MAILSLOT\\BROWSE\0".utf8) + content
    }

    @Test("A datagram with an announcement")
    func datagram() throws {
        let content = mailslot(announcement)
        let head = Data([0x11, 0x0A, 0x12, 0x34, 10, 0, 0, 5, 0, 138])
        let names = name("FILES", 0) + name("WORKGROUP", 0x1D)
        let data = head + Data([0, UInt8(names.count + content.count), 0, 0]) + names + content
        let datagram = try #require(NetBIOSDatagram.parse(data))
        #expect(datagram.kind == .directGroup)
        #expect(datagram.id == 0x1234)
        #expect(datagram.sourceAddress.description == "10.0.0.5")
        #expect(datagram.source?.description == "FILES<00>")
        #expect(datagram.destination?.description == "WORKGROUP<1d>")
        let message = try #require(MailslotMessage.parse(datagram.content))
        #expect(message.name == "\\MAILSLOT\\BROWSE")
        guard case .host(let host)? = BrowserMessage(message.data) else {
            Issue.record("no announcement")
            return
        }
        #expect(host.name == "FILES")
        #expect(host.version == "6.1")
        #expect(host.serverType == 0x0080_9003)
        #expect(host.comment == "File server")
        for count in 0..<(head.count + 4 + names.count) { #expect(NetBIOSDatagram.parse(data.prefix(count)) == nil) }
        for count in 0..<content.count { #expect(MailslotMessage.parse(content.prefix(count)) == nil) }
    }

    @Test("Other messages of the browser, and an error")
    func browser() {
        #expect(BrowserMessage(Data([2, 0]) + Data("PC\0".utf8)) == .announcementRequest(from: "PC"))
        #expect(
            BrowserMessage(Data([8, 1, 0x03, 0x0F, 0x01, 0x20, 0, 0, 1, 0, 0, 0, 0, 0]) + Data("PC\0".utf8))
                == .election(from: "PC", criteria: 0x2001_0F03))
        #expect(BrowserMessage(Data([9, 4, 0, 0, 0, 1])) == .backupListRequest(count: 4))
        #expect(BrowserMessage(Data([10, 2, 0, 0, 0, 1]) + Data("A\0B\0".utf8)) == .backupList(["A", "B"]))
        #expect(BrowserMessage(Data([10, 200, 0, 0, 0, 1]) + Data("A\0".utf8)) == nil)
        #expect(BrowserMessage(Data()) == nil)
        let error = NetBIOSDatagram.parse(Data([0x13, 0, 0, 1, 10, 0, 0, 5, 0, 138, 0x82]))
        #expect(error?.errorCode == 0x82)
        #expect(NetBIOSDatagram.parse(Data([0x20, 0, 0, 1, 10, 0, 0, 5, 0, 138, 0x82])) == nil)
    }

    @Test("The session service")
    func session() {
        let request = Data([0x81, 0, 0, 68]) + name("FILES", 0x20) + name("PC", 0)
        #expect(
            NetBIOSSessionMessage.parse(request)
                == .message(.request(called: NetBIOSName(name: "FILES", suffix: 0x20), calling: NetBIOSName(name: "PC", suffix: 0)), bytesConsumed: 72))
        for count in 0..<72 { #expect(NetBIOSSessionMessage.parse(request.prefix(count)) == .incomplete) }
        #expect(NetBIOSSessionMessage.parse(Data([0x82, 0, 0, 0])) == .message(.accepted, bytesConsumed: 4))
        #expect(NetBIOSSessionMessage.parse(Data([0x83, 0, 0, 1, 0x82])) == .message(.refused(0x82), bytesConsumed: 5))
        #expect(
            NetBIOSSessionMessage.parse(Data([0x84, 0, 0, 6, 10, 0, 0, 9, 0, 139]))
                == .message(.redirected(to: IPv4Address(rawValue: 0x0A00_0009), port: 139), bytesConsumed: 10))
        #expect(NetBIOSSessionMessage.parse(Data([0x85, 0, 0, 0])) == .message(.keepAlive, bytesConsumed: 4))
        #expect(NetBIOSSessionMessage.parse(Data([0, 1, 0, 2])) == .message(.message(length: 0x10002), bytesConsumed: 4))
        #expect(NetBIOSSessionMessage.parse(Data([0x83, 0, 0, 0])) == .malformed)
        #expect(NetBIOSSessionMessage.parse(Data([0x81, 1, 0, 0])) == .malformed)
        #expect(NetBIOSSessionMessage.parse(Data("GET / HT".utf8)) == .malformed)
        #expect(NetBIOSSessionMessage.reason(0x82) == "called name not present")
    }

    @Test("Requests and replies of NCP")
    func ncp() throws {
        // Read 512 bytes of a file, as connection 0x0102.
        let content = Data([0]) + Data([1, 0, 2, 0, 3, 0]) + Data([0, 0, 0, 0, 2, 0])
        let request = Data("DmdT".utf8) + Data([0, 0, 0, 36, 0, 0, 0, 1, 0, 0, 0x10, 0]) + Data([0x22, 0x22, 7, 2, 1, 1, 72]) + content
        guard case .message(let read, 36) = NCPMessage.parse(request) else {
            Issue.record("no request")
            return
        }
        #expect(read.body == .request(function: 72, subfunction: nil))
        #expect(read.sequence == 7)
        #expect(read.connection == 0x0102)
        #expect(read.contentLength == 13)
        #expect(NCPMessage.name(ofFunction: 72) == "READ_FILE")

        let login = Data("DmdT".utf8) + Data([0, 0, 0, 30, 0, 0, 0, 1, 0, 0, 0, 20]) + Data([0x22, 0x22, 8, 2, 1, 1, 23, 0, 4, 54, 0, 0, 0, 1])
        guard case .message(let bindery, 30) = NCPMessage.parse(login) else {
            Issue.record("no request")
            return
        }
        #expect(bindery.body == .request(function: 23, subfunction: 54))

        #expect(NCPMessage.name(ofFunction: 23, 54) == "BINDERY.GET_OBJECT_NAME")
        #expect(bindery.objectName == nil)
        #expect(NCPMessage.name(ofFunction: 104, 2) == "DIRECTORY_SERVICES.2")

        // A login with a key: the key, the type of a user, and the name.
        let keyed = Data([0x22, 0x22, 9, 2, 1, 1, 23, 0, 17, 24, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 5]) + Data("ALICE".utf8)
        let frame = Data("DmdT".utf8) + Data([0, 0, 0, UInt8(16 + keyed.count), 0, 0, 0, 1, 0, 0, 0, 20]) + keyed
        guard case .message(let user, _) = NCPMessage.parse(frame) else {
            Issue.record("no request")
            return
        }
        #expect(user.objectName == "ALICE")
        for count in 0..<frame.count { #expect(NCPMessage.parse(frame.prefix(count)) == .incomplete) }

        let reply = Data("tNcP".utf8) + Data([0, 0, 0, 18]) + Data([0x33, 0x33, 7, 2, 1, 1, 0x93, 0, 0, 0])
        guard case .message(let answer, 18) = NCPMessage.parse(reply) else {
            Issue.record("no reply")
            return
        }
        #expect(answer.body == .reply(completionCode: 0x93, connectionStatus: 0))
        #expect(NCPMessage.meaning(ofCode: 0x93) == "NO_READ_PRIVILEGES")
        for count in 0..<18 { #expect(NCPMessage.parse(reply.prefix(count)) == .incomplete) }
        #expect(NCPMessage.parse(Data("tNcP".utf8) + Data([0xFF, 0, 0, 18]) + reply.dropFirst(8)) == .malformed)
        #expect(NCPMessage.parse(Data("tNcP".utf8) + Data([0, 0, 0, 4]) + reply.dropFirst(8)) == .malformed)
        #expect(NCPMessage.parse(Data("GET / HTTP/1.1".utf8)) == .malformed)
    }
}
