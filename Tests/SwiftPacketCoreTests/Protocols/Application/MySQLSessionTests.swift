import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("MySQL sessions")
struct MySQLSessionTests {
    private let text = { (value: String) in Data([UInt8(value.utf8.count)]) + Data(value.utf8) }

    /// Capabilities: the usual ones, with or without an end marker after the columns.
    private func start(_ capabilities: UInt32, _ session: inout MySQLSession) throws {
        var greeting = Data([10])
        greeting += Data("8.0.36\0".utf8)
        greeting += [1, 0, 0, 0] as [UInt8]
        greeting += Data(repeating: 65, count: 8)
        greeting += [0, 0xff, 0xff, 255, 2, 0, 0xff, 0xff, 21] as [UInt8]
        greeting += Data(count: 10)
        greeting += Data(repeating: 66, count: 12)
        greeting.append(0)
        greeting += Data("mysql_native_password\0".utf8)
        guard case .handshake(let handshake) = send(greeting, true, &session) else {
            Issue.record("Expected a handshake")
            return
        }
        #expect(handshake.serverVersion == "8.0.36")
        let flags = (0..<4).map { UInt8(truncatingIfNeeded: capabilities >> (8 * $0)) }
        let attributes = text("_os") + text("Linux")
        var answer = Data(flags)
        answer += [0, 0, 0, 1, 255] as [UInt8]
        answer += Data(count: 23)
        answer += Data("app\0".utf8)
        answer += [2, 1, 2] as [UInt8]
        answer += Data("mysql_native_password\0".utf8)
        answer.append(UInt8(attributes.count))
        answer += attributes
        guard case .handshakeResponse(let response) = send(answer, false, &session) else {
            Issue.record("Expected a response")
            return
        }
        #expect(response.username == "app")
        #expect(response.attributes == ["_os": "Linux"])
        guard case .ok = send(hexBytes("00 00 00 0200 0000"), true, &session) else {
            Issue.record("Expected the end of the login")
            return
        }
    }
    private func send(_ payload: Data, _ fromServer: Bool, _ session: inout MySQLSession) -> MySQLMessage {
        session.receive(MySQLPacket(sequenceID: 0, payload: payload, bytesConsumed: 4 + payload.count), fromServer: fromServer)
    }
    private func column(_ name: String, _ type: UInt8) -> Data {
        var bytes = Data()
        for part in ["def", "shop", "t", "t", name, name] { bytes += text(part) }
        bytes += hexBytes("0c ff00 fc030000")
        bytes.append(type)
        bytes += hexBytes("0000 00 0000")
        return bytes
    }
    private static let modern: UInt32 = 0x0198_a205

    @Test("A result set, with and without a marker after the columns", arguments: [modern, modern & ~0x0100_0000])
    func query(capabilities: UInt32) throws {
        var session = MySQLSession()
        try start(capabilities, &session)
        #expect(send(Data([3]) + Data("SELECT 1".utf8), false, &session) == .command(.query(sql: "SELECT 1", attributes: [])))
        #expect(send(Data([2]), true, &session) == .columnCount(2))
        guard case .column(let first) = send(column("a", 8), true, &session) else {
            Issue.record("Expected a column")
            return
        }
        #expect(first.name == "a")
        #expect(first.type.name == "longlong")
        _ = send(column("b", 253), true, &session)
        if capabilities & 0x0100_0000 == 0 {
            #expect(send(hexBytes("fe 0000 0200"), true, &session) == .endOfColumns(status: .autocommit))
        }
        #expect(send(hexBytes("01 37 fb"), true, &session) == .row([Data("7".utf8), nil]))
        let end = hexBytes(capabilities & 0x0100_0000 == 0 ? "fe 0100 0200" : "fe 00 00 0200 0100")
        #expect(send(end, true, &session) == .endOfRows(status: .autocommit, warnings: 1))
        #expect(send(Data([14]), false, &session) == .command(.ping))
        #expect(
            send(hexBytes("ff 2804 2334 32303030 6f6f7073"), true, &session)
                == .error(MySQLError(code: 1064, sqlState: "42000", message: "oops")))
    }

    @Test("A prepared statement with parameters and binary rows")
    func prepared() throws {
        var session = MySQLSession()
        try start(Self.modern, &session)
        _ = send(Data([22]) + Data("SELECT a, b FROM t WHERE a = ? AND b = ?".utf8), false, &session)
        #expect(
            send(hexBytes("00 01000000 0200 0200 00 0000"), true, &session)
                == .prepared(statement: 1, columns: 2, parameters: 2, warnings: 0))
        for (name, type) in [("?", 253), ("?", 253), ("a", 8), ("b", 253)] as [(String, UInt8)] {
            guard case .column = send(column(name, type), true, &session) else {
                Issue.record("Expected a column")
                return
            }
        }
        // The second parameter is NULL.
        let execute = hexBytes("17 01000000 00 01000000 02 01 0800 fd00 0500000000000000")
        guard case .command(.execute(1, false, let parameters)) = send(execute, false, &session) else {
            Issue.record("Expected an execution")
            return
        }
        #expect(parameters.map(\.value) == [hexBytes("0500000000000000"), nil])
        #expect(parameters.map(\.type.name) == ["longlong", "var_string"])
        #expect(send(Data([2]), true, &session) == .columnCount(2))
        _ = send(column("a", 8), true, &session)
        _ = send(column("b", 253), true, &session)
        #expect(
            send(hexBytes("00 08 0900000000000000"), true, &session) == .binaryRow([hexBytes("0900000000000000"), nil]))
    }

    @Test("Several results, a requested file and a refused connection")
    func others() throws {
        var session = MySQLSession()
        try start(Self.modern, &session)
        _ = send(Data([3]) + Data("UPDATE a; UPDATE b".utf8), false, &session)
        guard case .ok(let first) = send(hexBytes("00 03 00 0a00 0000"), true, &session),
            case .ok(let second) = send(hexBytes("00 01 07 0200 0000"), true, &session)
        else {
            Issue.record("Expected two results")
            return
        }
        #expect(first.status.contains(.moreResults) && first.affectedRows == 3)
        #expect(second.lastInsertID == 7)
        _ = send(Data([3]) + Data("LOAD DATA LOCAL".utf8), false, &session)
        #expect(send(Data([0xfb]) + Data("a.csv".utf8), true, &session) == .fileRequest(name: "a.csv"))
        #expect(send(Data("1,2".utf8), false, &session) == .fileData(Data("1,2".utf8)))
        #expect(send(Data(), false, &session) == .fileData(Data()))
        guard case .ok = send(hexBytes("00 01 00 0200 0000"), true, &session) else {
            Issue.record("Expected the end of the load")
            return
        }
        #expect(send(Data([1]), false, &session) == .command(.quit))

        var refused = MySQLSession()
        #expect(
            send(hexBytes("ff 1004") + Data("Too many".utf8), true, &refused)
                == .error(MySQLError(code: 1040, sqlState: nil, message: "Too many")))
    }

    @Test("Compressed packets")
    func compressed() throws {
        // The zlib of Python packed the letter "a" twenty times.
        let plain = try #require(MySQLCompressedPacket.parse(hexBytes("050000 00 000000 0100000001")))
        #expect(plain.contents == hexBytes("0100000001"))
        let packed = try #require(MySQLCompressedPacket.parse(hexBytes("0b0000 01 140000 789c4b4c c404004f a60795")))
        #expect(packed.contents == Data(repeating: 97, count: 20))
        #expect(MySQLCompressedPacket.parse(hexBytes("050000 00 000000 0100")) == nil)
    }
}
