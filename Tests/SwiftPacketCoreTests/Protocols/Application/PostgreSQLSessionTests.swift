import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("PostgreSQL sessions")
struct PostgreSQLSessionTests {
    private func typed(_ type: Character, _ body: Data) -> Data {
        let length = body.count + 4
        return Data([type.asciiValue!, 0, 0, UInt8(length >> 8), UInt8(length & 255)]) + body
    }
    private func text(_ values: String...) -> Data { values.reduce(Data()) { $0 + Data($1.utf8) + [0] } }

    private func receive(_ bytes: Data, _ fromServer: Bool, _ session: inout PostgreSQLSession) -> PostgreSQLSession.Message? {
        guard let (message, length) = session.receive(bytes, fromServer: fromServer) else { return nil }
        #expect(length == bytes.count)
        return message
    }

    @Test("Requests for encryption, a SASL login and a query")
    func login() {
        var session = PostgreSQLSession()
        #expect(receive(hexBytes("00000008 04d21630"), false, &session) == .gssEncryptionRequest)
        #expect(receive(Data("N".utf8), true, &session) == .encryptionReply(accepted: false))
        #expect(receive(hexBytes("00000008 04d2162f"), false, &session) == .tlsRequest)
        #expect(receive(Data("N".utf8), true, &session) == .encryptionReply(accepted: false))
        let start = hexBytes("00030002") + text("user", "app") + [0]
        #expect(
            receive(Data([0, 0, 0, UInt8(start.count + 4)]) + start, false, &session)
                == .startup(major: 3, minor: 2, parameters: ["user": "app"]))
        #expect(
            receive(typed("v", hexBytes("00000000 00000001") + text("_pq_.x")), true, &session)
                == .negotiateProtocolVersion(newestMinor: 0, unknownOptions: ["_pq_.x"]))
        #expect(
            receive(typed("R", hexBytes("0000000a") + text("SCRAM-SHA-256") + [0]), true, &session)
                == .authentication(.sasl(mechanisms: ["SCRAM-SHA-256"])))
        #expect(
            receive(typed("p", text("SCRAM-SHA-256") + hexBytes("00000003") + Data("n,,".utf8)), false, &session)
                == .saslInitialResponse(mechanism: "SCRAM-SHA-256", Data("n,,".utf8)))
        #expect(receive(typed("p", Data("c=".utf8)), false, &session) == .saslResponse(Data("c=".utf8)))
        #expect(receive(typed("R", hexBytes("00000000")), true, &session) == .authentication(.ok))
        #expect(receive(typed("Z", Data("I".utf8)), true, &session) == .ready(.idle))

        #expect(receive(typed("Q", text("SELECT 1")), false, &session) == .query("SELECT 1"))
        let column = text("a") + hexBytes("00000000 0000 00000017 0004 ffffffff 0001")
        guard case .rowDescription(let columns)? = receive(typed("T", hexBytes("0001") + column), true, &session) else {
            Issue.record("Expected a row description")
            return
        }
        #expect(columns.map(\.type.name) == ["int4"])
        #expect(columns.map(\.format) == [.binary])
        #expect(receive(typed("D", hexBytes("0002 00000001 31 ffffffff")), true, &session) == .row([Data("1".utf8), nil]))
        guard case .commandComplete(let tag)? = receive(typed("C", text("INSERT 0 12")), true, &session) else {
            Issue.record("Expected a command tag")
            return
        }
        #expect(tag.command == "INSERT")
        #expect(tag.rows == 12)
        guard case .error(let error)? = receive(typed("E", text("SERROR", "C42601", "Moops") + [0]), true, &session) else {
            Issue.record("Expected an error")
            return
        }
        #expect(error.code == "42601" && error.severity == "ERROR" && error.message == "oops")
        #expect(receive(typed("E", text("") + hexBytes("00000002")), false, &session) == .execute(portal: "", maximumRows: 2))
    }

    @Test("A count of billions reserves no memory for them")
    func hugeCount() {
        var session = PostgreSQLSession()
        _ = session.receive(hexBytes("00000009 00030000 00"), fromServer: false)
        let message = session.receive(typed("v", hexBytes("00000002 ffffffff") + text("a")), fromServer: true)?.message
        if case .negotiateProtocolVersion = message { Issue.record("The options are missing") }
        #expect(throws: DecodingError.self) {
            var reader = ByteReader(hexBytes("0001 0002"))
            _ = try readList(UInt64.max) { _ in try reader.readUInt16() }
        }
    }

    @Test("A bind message with one format for all values")
    func bind() {
        var session = PostgreSQLSession()
        _ = session.receive(hexBytes("00000009 00030000 00"), fromServer: false)
        let body = text("", "s1") + hexBytes("0001 0001 0002 00000002 0007 ffffffff 0000")
        #expect(
            receive(typed("B", body), false, &session)
                == .bind(
                    portal: "", statement: "s1",
                    parameters: [.init(format: .binary, bytes: Data([0, 7])), .init(format: .binary, bytes: nil)],
                    resultFormats: []))
    }

    @Test("Cancellation and replication")
    func others() {
        var session = PostgreSQLSession()
        #expect(
            receive(hexBytes("00000010 04d2162e 00001267 01020304"), false, &session)
                == .cancelRequest(processID: 4711, key: hexBytes("01020304")))
        var replica = PostgreSQLSession()
        _ = replica.receive(hexBytes("00000009 00030000 00"), fromServer: false)
        #expect(receive(typed("W", Data([0, 0, 0])), true, &replica) == .copyBoth(format: .text, columns: []))
        let alive = Data("k".utf8) + hexBytes("0000000003000100 0000000000000005 01")
        #expect(
            receive(typed("d", alive), true, &replica)
                == .replication(.keepalive(end: 0x0300_0100, time: 5, needsReply: true)))
        #expect(replica.receive(Data([0x5a, 0, 0, 0]), fromServer: true) == nil)
    }
}
