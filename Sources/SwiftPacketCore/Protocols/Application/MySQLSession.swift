import Foundation

// MARK: - Contents of MySQL packets, which depend on what came before

/// A packet of a compressed session: a length, a sequence number and the length before compression.
///
/// Its contents are a piece of the stream of ordinary packets.
public struct MySQLCompressedPacket: Sendable, Equatable {
    public let sequenceID: UInt8
    /// Zero if the payload is not compressed.
    public let originalLength: Int
    public let payload: Data
    public var bytesConsumed: Int { 7 + payload.count }

    public static func parse(_ data: Data) -> MySQLCompressedPacket? {
        var reader = ByteReader(data)
        guard let length = try? reader.readUnsignedLE(3), let sequence = try? reader.readUInt8(),
            let original = try? reader.readUnsignedLE(3), let payload = try? reader.readBytes(Int(length))
        else { return nil }
        return MySQLCompressedPacket(sequenceID: sequence, originalLength: Int(original), payload: payload)
    }

    /// The bytes before zlib compression. `nil` if they are damaged or use Zstandard.
    public var contents: Data? {
        originalLength == 0 ? payload : Inflate.expand(payload, .zlib, maximumLength: originalLength)
    }
}

/// A command from the client.
public enum MySQLCommand: Sendable, Equatable {
    case quit
    case initDatabase(String)
    case query(sql: String, attributes: [MySQLParameter])
    case fieldList(table: String, wildcard: String)
    case refresh(UInt8)
    case statistics
    case processKill(connection: UInt32)
    case debug
    case ping
    case changeUser(user: String, database: String, authPluginName: String?)
    case binlogDump(position: UInt64, serverID: UInt32, file: String, isGTID: Bool)
    case registerReplica(serverID: UInt32, port: UInt16)
    case prepare(sql: String)
    /// `parameters` is empty if the statement was prepared before the start of the capture.
    case execute(statement: UInt32, opensCursor: Bool, parameters: [MySQLParameter])
    case sendLongData(statement: UInt32, parameter: UInt16, Data)
    case close(statement: UInt32)
    case resetStatement(UInt32)
    case fetch(statement: UInt32, rows: UInt32)
    case setOption(UInt16)
    case resetConnection
    case clone
    case other(code: UInt8, Data)
}

/// A bound parameter or a query attribute. The value has the binary format of its type.
public struct MySQLParameter: Sendable, Equatable {
    public let name: String?
    public let type: MySQLColumnType
    public let isUnsigned: Bool
    /// `nil` for NULL.
    public let value: Data?
}

/// The type of a column or parameter.
public struct MySQLColumnType: Sendable, Hashable, CustomStringConvertible {
    public let code: UInt8
    public init(code: UInt8) { self.code = code }

    private static let names: [UInt8: String] = [
        0: "decimal", 1: "tiny", 2: "short", 3: "long", 4: "float", 5: "double", 6: "null", 7: "timestamp",
        8: "longlong", 9: "int24", 10: "date", 11: "time", 12: "datetime", 13: "year", 15: "varchar", 16: "bit",
        242: "vector", 245: "json", 246: "newdecimal", 247: "enum", 248: "set", 249: "tiny_blob",
        250: "medium_blob", 251: "long_blob", 252: "blob", 253: "var_string", 254: "string", 255: "geometry",
    ]
    /// The name after `MYSQL_TYPE_` in lowercase.
    public var name: String? { Self.names[code] }
    public var description: String { name ?? "type-\(code)" }

    /// The bytes of a binary value of this type.
    func value(_ reader: inout ByteReader) throws -> Data {
        switch code {
        case 6: Data()
        case 1: try reader.readBytes(1)
        case 2, 13: try reader.readBytes(2)
        case 3, 4, 9: try reader.readBytes(4)
        case 5, 8: try reader.readBytes(8)
        case 7, 10, 11, 12: try reader.readBytes(Int(reader.readUInt8()))
        default: try reader.readMySQLBytes()
        }
    }
}

public struct MySQLColumn: Sendable, Equatable {
    public let schema: String
    /// The alias of the table, and its own name.
    public let table: String
    public let originalTable: String
    public let name: String
    public let originalName: String
    public let characterSet: UInt16
    public let length: UInt32
    public let type: MySQLColumnType
    public let flags: UInt16
    public let decimals: UInt8
}

/// The bits that end most replies.
public struct MySQLStatus: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public static let inTransaction = MySQLStatus(rawValue: 1)
    public static let autocommit = MySQLStatus(rawValue: 2)
    public static let moreResults = MySQLStatus(rawValue: 8)
    public static let cursorExists = MySQLStatus(rawValue: 0x40)
    public static let lastRowSent = MySQLStatus(rawValue: 0x80)
    public static let sessionStateChanged = MySQLStatus(rawValue: 0x4000)
}

public struct MySQLOK: Sendable, Equatable {
    public enum StateChange: Sendable, Equatable {
        case variable(name: String, value: String)
        case schema(String)
        case other(type: UInt8, Data)
    }
    public let affectedRows: UInt64
    public let lastInsertID: UInt64
    public let status: MySQLStatus
    public let warnings: UInt16
    public let info: String
    public let stateChanges: [StateChange]
}

public struct MySQLError: Sendable, Equatable {
    public let code: UInt16
    /// Absent in errors before the login.
    public let sqlState: String?
    public let message: String
}

/// An entry of the log that a server sends to its replicas.
public struct MySQLBinlogEvent: Sendable, Equatable {
    public enum Body: Sendable, Equatable {
        case query(schema: String, sql: String)
        case rotate(position: UInt64, file: String)
        case commit(transaction: UInt64)
        case heartbeat(file: String)
        case format(serverVersion: String)
        case other(Data)
    }
    /// Seconds since 1970.
    public let time: UInt32
    public let type: UInt8
    public let serverID: UInt32
    public let nextPosition: UInt32
    public let flags: UInt16
    public let body: Body
}

/// What a packet means at its place in the connection.
public enum MySQLMessage: Sendable, Equatable {
    case handshake(MySQLInitialHandshake)
    /// The client starts TLS after this packet.
    case tlsRequest(capabilities: UInt32)
    case handshakeResponse(MySQLHandshakeResponse)
    case authSwitch(plugin: String, data: Data)
    /// More from the server. For `caching_sha2_password`, 3 is success and 4 asks for the password.
    case authMoreData(Data)
    case authNextFactor(plugin: String, data: Data)
    /// More from the client.
    case authResponse(Data)
    case command(MySQLCommand)
    case ok(MySQLOK)
    case error(MySQLError)
    /// The start of a result set.
    case columnCount(Int)
    case column(MySQLColumn)
    case endOfColumns(status: MySQLStatus)
    /// Values as text. `nil` is NULL.
    case row([Data?])
    /// Values in the binary format of the column types. `nil` is NULL.
    case binaryRow([Data?])
    case endOfRows(status: MySQLStatus, warnings: UInt16)
    case prepared(statement: UInt32, columns: Int, parameters: Int, warnings: UInt16)
    /// The server asks for a file, which the client sends in the packets that follow.
    case fileRequest(name: String)
    /// Empty at the end of the file.
    case fileData(Data)
    case statistics(String)
    case binlogEvent(MySQLBinlogEvent)
    /// A piece of a packet of 16 MiB or more. The last piece brings the message.
    case partial
    case unknown(Data)
}

/// Reads the packets of one MySQL connection from its start.
///
/// Give it each ``MySQLPacket`` of both sides in order. After ``MySQLMessage/tlsRequest(capabilities:)``
/// the packets are inside TLS, and while ``isCompressed`` is true they are inside
/// ``MySQLCompressedPacket`` ones.
public struct MySQLSession: Sendable {
    private enum Reply: Sendable {
        case login
        case plain
        case statistics
        case prepare
        case results(binary: Bool, statement: UInt32?)
        case fieldList
        case rows(binary: Bool, statement: UInt32?)
        case definitions(left: Int, Next)
        case binlog
    }
    private indirect enum Next: Sendable {
        case rows(binary: Bool, statement: UInt32?)
        case columns(Int)
        case nothing
    }
    private enum Phase: Sendable { case greeting, login, commands, file }

    /// Flags that both sides support.
    public private(set) var capabilities: UInt32 = 0
    public private(set) var isCompressed = false
    /// The columns of the current result set.
    public private(set) var columns: [MySQLColumn] = []

    private var phase = Phase.greeting
    private var replies: [Reply] = []
    private var statementParameters: [UInt32: Int] = [:]
    private var statementTypes: [UInt32: [(type: MySQLColumnType, isUnsigned: Bool, name: String?)]] = [:]
    private var statementColumns: [UInt32: [MySQLColumn]] = [:]
    private var pieces: [Bool: Data] = [:]

    public init() {}

    private func has(_ bit: Int) -> Bool { capabilities & (1 << UInt32(bit)) != 0 }
    private var hasEOF: Bool { !has(24) }

    public mutating func receive(_ packet: MySQLPacket, fromServer: Bool) -> MySQLMessage {
        if packet.payload.count == 0xff_ffff {
            pieces[fromServer, default: Data()] += packet.payload
            return .partial
        }
        let payload = pieces.removeValue(forKey: fromServer).map { $0 + packet.payload } ?? packet.payload
        let whole = MySQLPacket(sequenceID: packet.sequenceID, payload: payload, bytesConsumed: packet.bytesConsumed)
        return (try? fromServer ? server(whole) : client(whole)) ?? .unknown(payload)
    }

    // MARK: Client

    private mutating func client(_ packet: MySQLPacket) throws -> MySQLMessage {
        let payload = packet.payload
        switch phase {
        case .greeting, .login:
            if payload.count == 32 {
                capabilities = UInt32(try LittleEndian.number(payload.prefix(4)))
                if has(11) { return .tlsRequest(capabilities: capabilities) }
            }
            if case .login? = replies.first { return .authResponse(payload) }
            guard let response = packet.parseHandshakeResponse() else { return .unknown(payload) }
            capabilities = response.capabilities
            replies = [.login]
            return .handshakeResponse(response)
        case .file:
            if payload.isEmpty { phase = .commands }
            return .fileData(payload)
        case .commands:
            if case .login? = replies.first { return .authResponse(payload) }
            return .command(try command(payload))
        }
    }

    private mutating func command(_ payload: Data) throws -> MySQLCommand {
        var reader = ByteReader(payload)
        func rest() -> String { String(decoding: reader.readRemaining(), as: UTF8.self) }
        let code = try reader.readUInt8()
        switch code {
        case 1: return .quit
        case 2:
            replies.append(.plain)
            return .initDatabase(rest())
        case 3:
            replies.append(.results(binary: false, statement: nil))
            var attributes: [MySQLParameter] = []
            if has(27) {
                let count = try reader.readMySQLCount()
                _ = try reader.readMySQLNumber()
                if count > 0 { attributes = try parameters(&reader, count, named: true, statement: nil) }
            }
            return .query(sql: rest(), attributes: attributes)
        case 4:
            replies.append(.fieldList)
            return .fieldList(table: try reader.readZeroTerminatedText(), wildcard: rest())
        case 7:
            replies.append(.plain)
            return .refresh(try reader.readUInt8())
        case 9:
            replies.append(.statistics)
            return .statistics
        case 12:
            replies.append(.plain)
            return .processKill(connection: try reader.readUInt32LE())
        case 13, 14, 31:
            replies.append(.plain)
            return code == 13 ? .debug : code == 14 ? .ping : .resetConnection
        case 17:
            replies.append(.login)
            let user = try reader.readZeroTerminatedText()
            try reader.skip(Int(reader.readUInt8()))
            let database = try reader.readZeroTerminatedText()
            var plugin: String?
            if has(19), reader.remaining > 2 {
                try reader.skip(2)
                plugin = try reader.readZeroTerminatedText()
            }
            return .changeUser(user: user, database: database, authPluginName: plugin)
        case 18:
            replies.append(.binlog)
            let position = try reader.readUInt32LE()
            try reader.skip(2)
            let server = try reader.readUInt32LE()
            return .binlogDump(position: UInt64(position), serverID: server, file: rest(), isGTID: false)
        case 21:
            replies.append(.plain)
            let server = try reader.readUInt32LE()
            for _ in 0..<3 { try reader.skip(Int(reader.readUInt8())) }
            return .registerReplica(serverID: server, port: try reader.readUInt16LE())
        case 22:
            replies.append(.prepare)
            return .prepare(sql: rest())
        case 23:
            let statement = try reader.readUInt32LE()
            replies.append(.results(binary: true, statement: statement))
            let flags = try reader.readUInt8()
            try reader.skip(4)
            var count = statementParameters[statement] ?? 0
            let isNamed = has(27)
            if isNamed, flags & 8 != 0 { count = try reader.readMySQLCount() }
            let list = count > 0 ? (try? parameters(&reader, count, named: isNamed, statement: statement)) ?? [] : []
            return .execute(statement: statement, opensCursor: flags & 7 != 0, parameters: list)
        case 24:
            let statement = try reader.readUInt32LE()
            return .sendLongData(statement: statement, parameter: try reader.readUInt16LE(), reader.readRemaining())
        case 25:
            let statement = try reader.readUInt32LE()
            statementParameters[statement] = nil
            statementTypes[statement] = nil
            statementColumns[statement] = nil
            return .close(statement: statement)
        case 26:
            replies.append(.plain)
            return .resetStatement(try reader.readUInt32LE())
        case 27:
            replies.append(.plain)
            return .setOption(try reader.readUInt16LE())
        case 28:
            let statement = try reader.readUInt32LE()
            replies.append(.rows(binary: true, statement: statement))
            return .fetch(statement: statement, rows: try reader.readUInt32LE())
        case 30:
            replies.append(.binlog)
            try reader.skip(2)
            let server = try reader.readUInt32LE()
            let file = try reader.readBytes(Int(reader.readUInt32LE()))
            return .binlogDump(
                position: try reader.readUnsignedLE(8), serverID: server, file: String(decoding: file, as: UTF8.self),
                isGTID: true)
        case 32:
            replies.append(.plain)
            return .clone
        default:
            replies.append(.plain)
            return .other(code: code, reader.readRemaining())
        }
    }

    private mutating func parameters(
        _ reader: inout ByteReader, _ count: Int, named: Bool, statement: UInt32?
    ) throws -> [MySQLParameter] {
        let nulls = Array(try reader.readBytes((count + 7) / 8))
        var types = statement.flatMap { statementTypes[$0] } ?? []
        // An execution may leave out types that an earlier one sent.
        if try reader.readUInt8() == 1 {
            types = []
            for _ in 0..<count {
                let (type, sign) = (try reader.readUInt8(), try reader.readUInt8())
                types.append((MySQLColumnType(code: type), sign & 0x80 != 0, named ? try reader.readMySQLText() : nil))
            }
            if let statement { statementTypes[statement] = types }
        }
        guard types.count == count else { return [] }
        return try types.enumerated().map { index, item in
            let isNull = nulls[index / 8] >> UInt8(index % 8) & 1 == 1
            return MySQLParameter(
                name: item.name, type: item.type, isUnsigned: item.isUnsigned,
                value: isNull ? nil : try item.type.value(&reader))
        }
    }

    // MARK: Server

    private mutating func server(_ packet: MySQLPacket) throws -> MySQLMessage {
        let payload = packet.payload
        let first = payload.first
        // Refused before the login, or ended while it waits.
        if first == 0xff, phase == .greeting || replies.isEmpty { return .error(try error(payload)) }
        if phase == .greeting {
            guard let handshake = packet.parseInitialHandshake() else { return .unknown(payload) }
            phase = .login
            return .handshake(handshake)
        }
        guard let reply = replies.first else { return .unknown(payload) }
        if first == 0xff {
            replies.removeFirst()
            return .error(try error(payload))
        }
        switch reply {
        case .login: return try login(payload)
        case .plain:
            replies.removeFirst()
            if first == 0xfe, payload.count < 9 { return try end(payload) }
            return .ok(try ok(payload))
        case .statistics:
            replies.removeFirst()
            return .statistics(String(decoding: payload, as: UTF8.self))
        case .prepare: return try prepared(payload)
        case .results(let binary, let statement): return try result(payload, binary: binary, statement: statement)
        case .fieldList:
            if first == 0xfe, payload.count < 9 {
                replies.removeFirst()
                return try end(payload)
            }
            return .column(try column(payload))
        case .definitions(let left, let next): return try definition(payload, left, next)
        case .rows(let binary, let statement): return try row(payload, binary: binary, statement: statement)
        case .binlog:
            if first == 0xfe {
                replies.removeFirst()
                return try end(payload)
            }
            return .binlogEvent(try event(payload))
        }
    }

    private mutating func login(_ payload: Data) throws -> MySQLMessage {
        var reader = ByteReader(payload)
        switch try reader.readUInt8() {
        case 0:
            replies.removeFirst()
            phase = .commands
            isCompressed = has(5) || has(26)
            return .ok(try ok(payload))
        case 1: return .authMoreData(reader.readRemaining())
        case 2:
            return .authNextFactor(plugin: try reader.readZeroTerminatedText(), data: reader.readRemaining())
        case 0xfe:
            guard !reader.isAtEnd else { return .authSwitch(plugin: "mysql_old_password", data: Data()) }
            return .authSwitch(plugin: try reader.readZeroTerminatedText(), data: reader.readRemaining())
        default: return .unknown(payload)
        }
    }

    private mutating func prepared(_ payload: Data) throws -> MySQLMessage {
        var reader = ByteReader(payload)
        try reader.skip(1)
        let statement = try reader.readUInt32LE()
        let (columns, parameters) = (Int(try reader.readUInt16LE()), Int(try reader.readUInt16LE()))
        try reader.skip(1)
        let warnings = try reader.readUInt16LE()
        statementParameters[statement] = parameters
        let hasDefinitions = try reader.isAtEnd || reader.readUInt8() == 1
        if hasDefinitions, parameters > 0 {
            replies[0] = .definitions(left: parameters, columns > 0 ? .columns(columns) : .nothing)
        } else if hasDefinitions, columns > 0 {
            replies[0] = .definitions(left: columns, .nothing)
        } else {
            replies.removeFirst()
        }
        self.columns = []
        return .prepared(statement: statement, columns: columns, parameters: parameters, warnings: warnings)
    }

    private mutating func result(_ payload: Data, binary: Bool, statement: UInt32?) throws -> MySQLMessage {
        var reader = ByteReader(payload)
        switch payload.first {
        case 0:
            let ok = try ok(payload)
            if !ok.status.contains(.moreResults) { replies.removeFirst() }
            return .ok(ok)
        case 0xfb:
            // An OK packet follows the file.
            replies[0] = .plain
            phase = .file
            return .fileRequest(name: String(decoding: payload.dropFirst(), as: UTF8.self))
        default:
            var hasDefinitions = true
            if has(25) { hasDefinitions = try reader.readUInt8() == 1 }
            let count = try reader.readMySQLCount()
            guard count > 0, count <= 4096, reader.isAtEnd else { return .unknown(payload) }
            let next = Next.rows(binary: binary, statement: statement)
            if hasDefinitions {
                columns = []
                replies[0] = .definitions(left: count, next)
            } else {
                replies[0] = .rows(binary: binary, statement: statement)
            }
            return .columnCount(count)
        }
    }

    private mutating func definition(_ payload: Data, _ left: Int, _ next: Next) throws -> MySQLMessage {
        func advance() {
            switch next {
            case .rows(let binary, let statement):
                if let statement { statementColumns[statement] = columns }
                replies[0] = .rows(binary: binary, statement: statement)
            case .columns(let count):
                columns = []
                replies[0] = .definitions(left: count, .nothing)
            case .nothing: replies.removeFirst()
            }
        }
        if left == 0 {
            // Older clients expect a marker after the definitions.
            advance()
            var reader = ByteReader(payload)
            guard try reader.readUInt8() == 0xfe else { return .unknown(payload) }
            try reader.skip(2)
            let status = MySQLStatus(rawValue: try reader.readUInt16LE())
            // The rows of a cursor wait for a fetch.
            if status.contains(.cursorExists), case .rows = next { replies.removeFirst() }
            return .endOfColumns(status: status)
        }
        let column = try column(payload)
        columns.append(column)
        if left == 1, !hasEOF { advance() } else { replies[0] = .definitions(left: left - 1, next) }
        return .column(column)
    }

    private mutating func row(_ payload: Data, binary: Bool, statement: UInt32?) throws -> MySQLMessage {
        if payload.first == 0xfe, hasEOF ? payload.count < 9 : payload.count < 0xff_ffff {
            let message = try end(payload)
            if case .endOfRows(let status, _) = message, status.contains(.moreResults) {
                replies[0] = .results(binary: binary, statement: statement)
            } else {
                replies.removeFirst()
            }
            return message
        }
        var reader = ByteReader(payload)
        if !binary {
            var values: [Data?] = []
            while !reader.isAtEnd {
                if try reader.peekUInt8() == 0xfb {
                    try reader.skip(1)
                    values.append(nil)
                } else {
                    values.append(try reader.readMySQLBytes())
                }
            }
            return .row(values)
        }
        try reader.skip(1)
        let columns = statement.flatMap { statementColumns[$0] } ?? columns
        let nulls = Array(try reader.readBytes((columns.count + 9) / 8))
        return .binaryRow(
            try columns.enumerated().map { index, column in
                // Two bits at the start of the map are not in use.
                let isNull = nulls[(index + 2) / 8] >> UInt8((index + 2) % 8) & 1 == 1
                return isNull ? nil : try column.type.value(&reader)
            })
    }

    /// The end of rows, in the form of an EOF packet or of an OK packet with another first byte.
    private func end(_ payload: Data) throws -> MySQLMessage {
        if !hasEOF, payload.count >= 7 {
            let ok = try ok(payload)
            return .endOfRows(status: ok.status, warnings: ok.warnings)
        }
        var reader = ByteReader(payload)
        try reader.skip(1)
        let warnings = try reader.readUInt16LE()
        return .endOfRows(status: MySQLStatus(rawValue: try reader.readUInt16LE()), warnings: warnings)
    }

    private func ok(_ payload: Data) throws -> MySQLOK {
        var reader = ByteReader(payload)
        try reader.skip(1)
        let (affected, id) = (try reader.readMySQLNumber(), try reader.readMySQLNumber())
        let status = MySQLStatus(rawValue: try reader.readUInt16LE())
        let warnings = try reader.readUInt16LE()
        var (info, changes) = ("", [MySQLOK.StateChange]())
        if !has(23) {
            info = String(decoding: reader.readRemaining(), as: UTF8.self)
        } else if !reader.isAtEnd {
            info = try reader.readMySQLText()
            if status.contains(.sessionStateChanged), !reader.isAtEnd {
                var list = ByteReader(try reader.readMySQLBytes())
                while !list.isAtEnd {
                    let type = try list.readUInt8()
                    let bytes = try list.readMySQLBytes()
                    var item = ByteReader(bytes)
                    switch type {
                    case 0: changes.append(.variable(name: try item.readMySQLText(), value: try item.readMySQLText()))
                    case 1: changes.append(.schema(try item.readMySQLText()))
                    default: changes.append(.other(type: type, bytes))
                    }
                }
            }
        }
        return MySQLOK(
            affectedRows: affected, lastInsertID: id, status: status, warnings: warnings, info: info,
            stateChanges: changes)
    }

    private func error(_ payload: Data) throws -> MySQLError {
        var reader = ByteReader(payload)
        try reader.skip(1)
        let code = try reader.readUInt16LE()
        var state: String?
        if !reader.isAtEnd, try reader.peekUInt8() == UInt8(ascii: "#") {
            try reader.skip(1)
            state = String(decoding: try reader.readBytes(5), as: UTF8.self)
        }
        return MySQLError(
            code: code, sqlState: state, message: String(decoding: reader.readRemaining(), as: UTF8.self))
    }

    private func column(_ payload: Data) throws -> MySQLColumn {
        var reader = ByteReader(payload)
        _ = try reader.readMySQLBytes()
        let texts = try readList(5) { _ in try reader.readMySQLText() }
        guard try reader.readMySQLNumber() == 12 else {
            throw DecodingError.malformed("The fixed fields of a MySQL column have the wrong length")
        }
        return MySQLColumn(
            schema: texts[0], table: texts[1], originalTable: texts[2], name: texts[3], originalName: texts[4],
            characterSet: try reader.readUInt16LE(), length: try reader.readUInt32LE(),
            type: MySQLColumnType(code: try reader.readUInt8()), flags: try reader.readUInt16LE(),
            decimals: try reader.readUInt8())
    }

    private func event(_ payload: Data) throws -> MySQLBinlogEvent {
        var reader = ByteReader(payload)
        try reader.skip(1)
        let time = try reader.readUInt32LE()
        let type = try reader.readUInt8()
        let server = try reader.readUInt32LE()
        try reader.skip(4)
        let (position, flags) = (try reader.readUInt32LE(), try reader.readUInt16LE())
        func text(_ data: Data) -> String { String(decoding: data, as: UTF8.self) }
        let body: MySQLBinlogEvent.Body
        switch type {
        case 2:
            try reader.skip(8)
            let schemaLength = Int(try reader.readUInt8())
            try reader.skip(2)
            try reader.skip(Int(reader.readUInt16LE()))
            let schema = text(try reader.readBytes(schemaLength))
            try reader.skip(1)
            body = .query(schema: schema, sql: text(reader.readRemaining()))
        case 4: body = .rotate(position: try reader.readUnsignedLE(8), file: text(reader.readRemaining()))
        case 15:
            try reader.skip(2)
            body = .format(serverVersion: text(try reader.readBytes(50).prefix { $0 != 0 }))
        case 16: body = .commit(transaction: try reader.readUnsignedLE(8))
        case 27: body = .heartbeat(file: text(reader.readRemaining()))
        default: body = .other(reader.readRemaining())
        }
        return MySQLBinlogEvent(
            time: time, type: type, serverID: server, nextPosition: position, flags: flags, body: body)
    }
}

private enum LittleEndian {
    static func number(_ data: Data) throws -> UInt64 {
        var reader = ByteReader(data)
        return try reader.readUnsignedLE(data.count)
    }
}

extension ByteReader {
    /// A length-encoded integer: one byte up to 250, or a mark and two, three or eight bytes.
    mutating func readMySQLNumber() throws -> UInt64 {
        switch try readUInt8() {
        case 0xfc: try readUnsignedLE(2)
        case 0xfd: try readUnsignedLE(3)
        case 0xfe: try readUnsignedLE(8)
        case let small: UInt64(small)
        }
    }
    /// A number of columns or parameters, which two bytes hold elsewhere in the protocol.
    fileprivate mutating func readMySQLCount() throws -> Int {
        let count = try readMySQLNumber()
        guard count <= UInt16.max else { throw DecodingError.invalidLength(Int(clamping: count)) }
        return Int(count)
    }
    mutating func readMySQLBytes() throws -> Data {
        let count = try readMySQLNumber()
        return try readBytes(Int(clamping: count))
    }
    mutating func readMySQLText() throws -> String { String(decoding: try readMySQLBytes(), as: UTF8.self) }
}
