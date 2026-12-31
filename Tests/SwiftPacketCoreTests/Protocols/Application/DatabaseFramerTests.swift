import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("PostgreSQL, MySQL, and Redis RESP framers")
struct DatabaseFramerTests {
    @Test("SP-35, SP-36, SP-37: PostgreSQL, MySQL, and Redis RESP2/RESP3 parsers")
    func databaseProtocols() throws {
        // SP-35: PostgreSQL SSLRequest + Startup + Query
        #expect(PostgreSQLFramer.parseStartup(Data([0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F])) == .sslRequest(consumed: 8))
        let pgParams = Data("user\0postgres\0database\0prod\0\0".utf8)
        let pgLen = 8 + pgParams.count
        var pgStartup = Data([0, 0, 0, UInt8(pgLen), 0, 3, 0, 0])
        pgStartup.append(pgParams)
        if case let .startup(maj, min, params, _) = PostgreSQLFramer.parseStartup(pgStartup) {
            #expect(maj == 3 && min == 0 && params["user"] == "postgres" && params["database"] == "prod")
        } else { Issue.record("Expected PG startup") }

        let sql = Data("SELECT 1\0".utf8)
        let pgQ = Data([UInt8(ascii: "Q"), 0, 0, 0, UInt8(4 + sql.count)]) + sql
        #expect(PostgreSQLFramer.parseMessage(pgQ) == .query(sql: "SELECT 1", consumed: 5 + sql.count))

        // SP-36: MySQL COM_QUERY & InitialHandshake
        let qPayload = Data([0x03]) + Data("SHOW TABLES".utf8)
        let myPkt = try #require(MySQLPacket.parse(Data([UInt8(qPayload.count), 0, 0, 0]) + qPayload))
        #expect(myPkt.comQuerySQL == "SHOW TABLES")

        // SP-37: Redis RESP2/RESP3
        let cmd = Data("*2\r\n$3\r\nGET\r\n$5\r\nmykey\r\n".utf8)
        guard case let .value(val, consumed) = RESPFramer.parse(cmd) else {
            Issue.record("Expected RESP value"); return
        }
        #expect(consumed == cmd.count)
        #expect(val.commandArguments == ["GET", "mykey"])
        #expect(RESPFramer.parse(Data("#t\r\n".utf8)) == .value(.boolean(true), consumed: 4))
        #expect(RESPFramer.parse(Data("_\r\n".utf8)) == .value(.null(.null), consumed: 3))
    }

    @Test("MySQL auth data of any length is skipped", arguments: [("14", 20), ("fc2c01", 300), ("fd2c0100", 300), ("fe2c01000000000000", 300)])
    func mysqlAuthDataLength(prefix: String, length: Int) throws {
        // PROTOCOL_41, CONNECT_WITH_DB, SECURE_CONNECTION, PLUGIN_AUTH, PLUGIN_AUTH_LENENC_CLIENT_DATA
        var payload = hexBytes("08822800 00000001 21") + Data(count: 23) + Data("bob\0".utf8)
        payload += hexBytes(prefix) + Data(repeating: 0x41, count: length)
        payload += Data("prod\0mysql_clear_password\0".utf8)
        let packet = MySQLPacket(sequenceID: 1, payload: payload, bytesConsumed: 4 + payload.count)
        let response = try #require(packet.parseHandshakeResponse())
        #expect(response.username == "bob")
        #expect(response.database == "prod")
        #expect(response.authPluginName == "mysql_clear_password")
    }

    @Test("a MySQL auth data length past the end leaves the rest unset", arguments: ["fc", "fcffff", "feffffffffffffffff", "fe"])
    func mysqlAuthDataTooLong(prefix: String) throws {
        let payload = hexBytes("08822800 00000001 21") + Data(count: 23) + Data("bob\0".utf8) + hexBytes(prefix)
        let packet = MySQLPacket(sequenceID: 1, payload: payload, bytesConsumed: 4 + payload.count)
        let response = try #require(packet.parseHandshakeResponse())
        #expect(response.username == "bob")
        #expect(response.database == nil)
    }

    @Test("a PostgreSQL Execute is not an ErrorResponse")
    func postgresExecute() {
        for body in ["00 00000000", "435f3100 00000000"] {  // unnamed portal, portal "C_1"
            let payload = hexBytes(body)
            let message = Data([0x45, 0, 0, 0, UInt8(4 + payload.count)]) + payload
            #expect(
                PostgreSQLFramer.parseMessage(message)
                    == .other(type: 0x45, payload: payload, consumed: message.count))
        }
        let error = Data([0x45, 0, 0, 0, 22]) + Data("SERROR\0C42601\0M!\0\0".utf8)
        #expect(
            PostgreSQLFramer.parseMessage(error)
                == .errorResponse(fields: ["S": "ERROR", "C": "42601", "M": "!"], consumed: 23))
    }
}
