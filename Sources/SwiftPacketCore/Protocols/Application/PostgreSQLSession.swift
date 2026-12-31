import Foundation

// MARK: - Every message of a PostgreSQL connection

/// Reads the messages of one PostgreSQL connection from its start.
///
/// Some messages have a meaning that depends on the direction, or on what the server asked for
/// last. ``PostgreSQLFramer`` reads single messages without this context.
public struct PostgreSQLSession: Sendable {
    public enum Message: Sendable, Equatable {
        // Before the login
        case startup(major: UInt16, minor: UInt16, parameters: [String: String])
        case tlsRequest
        case gssEncryptionRequest
        case cancelRequest(processID: UInt32, key: Data)
        /// The answer to a request for encryption: `S` or `G` accepts it and `N` declines it.
        case encryptionReply(accepted: Bool)

        // From the client
        case password(String)
        case saslInitialResponse(mechanism: String, Data?)
        case saslResponse(Data)
        case gssResponse(Data)
        case query(String)
        case parse(statement: String, sql: String, parameterTypes: [PostgreSQLType])
        case bind(portal: String, statement: String, parameters: [PostgreSQLValue], resultFormats: [PostgreSQLFormat])
        case describe(Target, String)
        case execute(portal: String, maximumRows: UInt32)
        case sync
        case flush
        case close(Target, String)
        case copyFail(String)
        case functionCall(function: UInt32, arguments: [PostgreSQLValue], resultFormat: PostgreSQLFormat)
        case terminate

        // From the server
        case authentication(PostgreSQLAuthentication)
        case parameterStatus(name: String, value: String)
        case backendKey(processID: UInt32, key: Data)
        case ready(PostgreSQLTransactionState)
        case rowDescription([PostgreSQLColumn])
        /// The values of a row. `nil` is NULL.
        case row([Data?])
        /// What a statement did, such as `INSERT 0 1`.
        case commandComplete(PostgreSQLCommandTag)
        case emptyQuery
        case error(PostgreSQLNotice)
        case notice(PostgreSQLNotice)
        case notification(processID: UInt32, channel: String, payload: String)
        case parseComplete
        case bindComplete
        case closeComplete
        case parameterDescription([PostgreSQLType])
        case noData
        case portalSuspended
        case copyIn(format: PostgreSQLFormat, columns: [PostgreSQLFormat])
        case copyOut(format: PostgreSQLFormat, columns: [PostgreSQLFormat])
        case copyBoth(format: PostgreSQLFormat, columns: [PostgreSQLFormat])
        case functionResult(Data?)
        case negotiateProtocolVersion(newestMinor: UInt32, unknownOptions: [String])

        // From both
        case copyData(Data)
        /// A message inside the copy stream of replication.
        case replication(PostgreSQLReplicationMessage)
        case copyDone
        case unknown(type: UInt8, Data)
    }
    public enum Target: Sendable, Hashable {
        case statement
        case portal
    }

    private enum Exchange: Sendable { case none, password, sasl, gss }
    private var isStarted = false
    private var isWaitingForEncryption = false
    private var exchange = Exchange.none
    private var isFirstSASL = false
    private var isReplicating = false

    public init() {}

    /// The message at the start of `data` and its length, or `nil` if it is incomplete.
    ///
    /// After a request for encryption and its acceptance, the rest of the connection is encrypted.
    /// Go on with the decrypted bytes.
    public mutating func receive(
        _ data: Data, fromServer: Bool, maximumMessageLength: Int = 1 << 30
    ) -> (message: Message, length: Int)? {
        guard let first = data.first else { return nil }
        if fromServer, isWaitingForEncryption, [UInt8(ascii: "S"), UInt8(ascii: "G"), UInt8(ascii: "N")].contains(first) {
            isWaitingForEncryption = false
            return (.encryptionReply(accepted: first != UInt8(ascii: "N")), 1)
        }
        var reader = ByteReader(data)
        let isUntyped = !fromServer && !isStarted
        let type = isUntyped ? 0 : (try? reader.readUInt8()) ?? 0
        guard let length = try? reader.readUInt32(), length >= 4, length <= maximumMessageLength,
            let body = try? reader.readBytes(Int(length) - 4)
        else { return nil }
        let message =
            isUntyped
            ? try? start(body) : fromServer ? try? server(type, body) : try? client(type, body)
        return (message ?? .unknown(type: type, body), reader.bytesRead)
    }

    private mutating func start(_ body: Data) throws -> Message {
        var reader = ByteReader(body)
        let code = try reader.readUInt32()
        switch code {
        case 80_877_102: return .cancelRequest(processID: try reader.readUInt32(), key: reader.readRemaining())
        case 80_877_103, 80_877_104:
            isWaitingForEncryption = true
            return code == 80_877_103 ? .tlsRequest : .gssEncryptionRequest
        default: break
        }
        var parameters: [String: String] = [:]
        while true {
            let name = try reader.readZeroTerminatedText()
            if name.isEmpty { break }
            parameters[name] = try reader.readZeroTerminatedText()
        }
        isStarted = true
        return .startup(
            major: UInt16(code >> 16), minor: UInt16(truncatingIfNeeded: code), parameters: parameters)
    }

    // MARK: Client

    private mutating func client(_ type: UInt8, _ body: Data) throws -> Message {
        var reader = ByteReader(body)
        func target() throws -> Target { try reader.readUInt8() == UInt8(ascii: "S") ? .statement : .portal }
        switch Character(UnicodeScalar(type)) {
        case "p":
            switch exchange {
            case .sasl where isFirstSASL:
                isFirstSASL = false
                let mechanism = try reader.readZeroTerminatedText()
                let count = try reader.readUInt32()
                return .saslInitialResponse(
                    mechanism: mechanism, count == .max ? nil : try reader.readBytes(Int(count)))
            case .sasl: return .saslResponse(body)
            case .gss: return .gssResponse(body)
            default: return .password(try reader.readZeroTerminatedText())
            }
        case "Q": return .query(try reader.readZeroTerminatedText())
        case "P":
            let (statement, sql) = (try reader.readZeroTerminatedText(), try reader.readZeroTerminatedText())
            return .parse(statement: statement, sql: sql, parameterTypes: try Self.types(&reader))
        case "B":
            let (portal, statement) = (try reader.readZeroTerminatedText(), try reader.readZeroTerminatedText())
            let formats = try Self.formats(&reader)
            return .bind(
                portal: portal, statement: statement, parameters: try Self.values(&reader, formats),
                resultFormats: try Self.formats(&reader))
        case "D": return .describe(try target(), try reader.readZeroTerminatedText())
        case "E": return .execute(portal: try reader.readZeroTerminatedText(), maximumRows: try reader.readUInt32())
        case "S": return .sync
        case "H": return .flush
        case "C": return .close(try target(), try reader.readZeroTerminatedText())
        case "f": return .copyFail(try reader.readZeroTerminatedText())
        case "F":
            let function = try reader.readUInt32()
            let formats = try Self.formats(&reader)
            return .functionCall(
                function: function, arguments: try Self.values(&reader, formats),
                resultFormat: PostgreSQLFormat(rawValue: try reader.readUInt16()) ?? .text)
        case "X": return .terminate
        case "d": return copy(body)
        case "c": return .copyDone
        default: return .unknown(type: type, body)
        }
    }

    // MARK: Server

    private mutating func server(_ type: UInt8, _ body: Data) throws -> Message {
        var reader = ByteReader(body)
        switch Character(UnicodeScalar(type)) {
        case "R":
            let request = try PostgreSQLAuthentication(&reader)
            switch request {
            case .cleartextPassword, .md5Password: exchange = .password
            case .sasl: (exchange, isFirstSASL) = (.sasl, true)
            case .gss, .sspi: exchange = .gss
            default: break
            }
            return .authentication(request)
        case "S":
            return .parameterStatus(name: try reader.readZeroTerminatedText(), value: try reader.readZeroTerminatedText())
        case "K": return .backendKey(processID: try reader.readUInt32(), key: reader.readRemaining())
        case "Z":
            isReplicating = false
            guard let state = PostgreSQLTransactionState(rawValue: try reader.readUInt8()) else { break }
            return .ready(state)
        case "T": return .rowDescription(try (0..<reader.readUInt16()).map { _ in try PostgreSQLColumn(&reader) })
        case "D": return .row(try (0..<reader.readUInt16()).map { _ in try Self.value(&reader) })
        case "C": return .commandComplete(PostgreSQLCommandTag(try reader.readZeroTerminatedText()))
        case "I": return .emptyQuery
        case "E": return .error(try PostgreSQLNotice(&reader))
        case "N": return .notice(try PostgreSQLNotice(&reader))
        case "A":
            return .notification(
                processID: try reader.readUInt32(), channel: try reader.readZeroTerminatedText(),
                payload: try reader.readZeroTerminatedText())
        case "1": return .parseComplete
        case "2": return .bindComplete
        case "3": return .closeComplete
        case "t": return .parameterDescription(try Self.types(&reader))
        case "n": return .noData
        case "s": return .portalSuspended
        case "G", "H", "W":
            let format: PostgreSQLFormat = try reader.readUInt8() == 1 ? .binary : .text
            let columns = try Self.formats(&reader)
            switch type {
            case UInt8(ascii: "G"): return .copyIn(format: format, columns: columns)
            case UInt8(ascii: "H"): return .copyOut(format: format, columns: columns)
            default:
                isReplicating = true
                return .copyBoth(format: format, columns: columns)
            }
        case "V": return .functionResult(try Self.value(&reader))
        case "v":
            let minor = try reader.readUInt32()
            return .negotiateProtocolVersion(
                newestMinor: minor, unknownOptions: try (0..<reader.readUInt32()).map { _ in try reader.readZeroTerminatedText() })
        case "d": return copy(body)
        case "c": return .copyDone
        default: break
        }
        return .unknown(type: type, body)
    }

    private func copy(_ body: Data) -> Message {
        if isReplicating, let message = try? PostgreSQLReplicationMessage(body) { return .replication(message) }
        return .copyData(body)
    }

    // MARK: Lists

    private static func types(_ reader: inout ByteReader) throws -> [PostgreSQLType] {
        try (0..<reader.readUInt16()).map { _ in PostgreSQLType(id: try reader.readUInt32()) }
    }
    private static func formats(_ reader: inout ByteReader) throws -> [PostgreSQLFormat] {
        try (0..<reader.readUInt16()).map { _ in PostgreSQLFormat(rawValue: try reader.readUInt16()) ?? .text }
    }
    private static func value(_ reader: inout ByteReader) throws -> Data? {
        let count = try reader.readUInt32()
        return count == .max ? nil : try reader.readBytes(Int(count))
    }
    /// No format means text for all values, and one format is that of all values.
    private static func values(_ reader: inout ByteReader, _ formats: [PostgreSQLFormat]) throws -> [PostgreSQLValue] {
        try (0..<Int(reader.readUInt16())).map { index in
            PostgreSQLValue(
                format: index < formats.count ? formats[index] : formats.first ?? .text, bytes: try value(&reader))
        }
    }
}

public enum PostgreSQLFormat: UInt16, Sendable, Hashable {
    case text = 0
    case binary = 1
}

public struct PostgreSQLValue: Sendable, Hashable {
    public let format: PostgreSQLFormat
    /// `nil` for NULL.
    public let bytes: Data?
}

/// A data type, by the number that it has in the catalog of the server.
public struct PostgreSQLType: Sendable, Hashable, CustomStringConvertible {
    public let id: UInt32
    public init(id: UInt32) { self.id = id }

    private static let names: [UInt32: String] = [
        16: "bool", 17: "bytea", 18: "char", 19: "name", 20: "int8", 21: "int2", 23: "int4", 24: "regproc",
        25: "text", 26: "oid", 27: "tid", 28: "xid", 29: "cid", 114: "json", 142: "xml", 600: "point", 601: "lseg",
        602: "path", 603: "box", 604: "polygon", 628: "line", 650: "cidr", 700: "float4", 701: "float8",
        705: "unknown", 718: "circle", 774: "macaddr8", 790: "money", 829: "macaddr", 869: "inet", 1000: "bool[]",
        1001: "bytea[]", 1005: "int2[]", 1007: "int4[]", 1009: "text[]", 1015: "varchar[]", 1016: "int8[]",
        1021: "float4[]", 1022: "float8[]", 1042: "bpchar", 1043: "varchar", 1082: "date", 1083: "time",
        1114: "timestamp", 1115: "timestamp[]", 1182: "date[]", 1184: "timestamptz", 1185: "timestamptz[]",
        1186: "interval", 1231: "numeric[]", 1266: "timetz", 1560: "bit", 1562: "varbit", 1700: "numeric",
        2249: "record", 2278: "void", 2950: "uuid", 2951: "uuid[]", 3614: "tsvector", 3615: "tsquery",
        3802: "jsonb", 3807: "jsonb[]", 3904: "int4range", 3906: "numrange", 3908: "tsrange", 3910: "tstzrange",
        3912: "daterange", 3926: "int8range",
    ]
    /// The name of a built-in type.
    public var name: String? { Self.names[id] }
    public var description: String { name ?? "type-\(id)" }
}

public struct PostgreSQLColumn: Sendable, Hashable {
    public let name: String
    /// Zero if the column does not come from a table.
    public let tableID: UInt32
    public let columnNumber: UInt16
    public let type: PostgreSQLType
    /// Bytes, or a negative number for a type of variable size.
    public let typeSize: Int16
    public let typeModifier: Int32
    public let format: PostgreSQLFormat

    init(_ reader: inout ByteReader) throws {
        name = try reader.readZeroTerminatedText()
        tableID = try reader.readUInt32()
        columnNumber = try reader.readUInt16()
        type = PostgreSQLType(id: try reader.readUInt32())
        typeSize = Int16(bitPattern: try reader.readUInt16())
        typeModifier = Int32(bitPattern: try reader.readUInt32())
        format = PostgreSQLFormat(rawValue: try reader.readUInt16()) ?? .text
    }
}

public enum PostgreSQLTransactionState: UInt8, Sendable, Hashable {
    case idle = 0x49
    case inTransaction = 0x54
    /// The server refuses statements until the transaction ends.
    case failed = 0x45
}

public enum PostgreSQLAuthentication: Sendable, Hashable {
    case ok
    case kerberos
    case cleartextPassword
    case md5Password(salt: Data)
    case gss
    case gssContinue(Data)
    case sspi
    case sasl(mechanisms: [String])
    case saslContinue(Data)
    case saslFinal(Data)
    case other(UInt32)

    init(_ reader: inout ByteReader) throws {
        switch try reader.readUInt32() {
        case 0: self = .ok
        case 2: self = .kerberos
        case 3: self = .cleartextPassword
        case 5: self = .md5Password(salt: try reader.readBytes(4))
        case 7: self = .gss
        case 8: self = .gssContinue(reader.readRemaining())
        case 9: self = .sspi
        case 10:
            var names: [String] = []
            while case let name = try reader.readZeroTerminatedText(), !name.isEmpty { names.append(name) }
            self = .sasl(mechanisms: names)
        case 11: self = .saslContinue(reader.readRemaining())
        case 12: self = .saslFinal(reader.readRemaining())
        case let code: self = .other(code)
        }
    }
}

/// The report of a finished statement.
public struct PostgreSQLCommandTag: Sendable, Hashable, CustomStringConvertible {
    public let description: String
    init(_ text: String) { description = text }

    /// The words before the numbers, such as `CREATE TABLE`.
    public var command: String {
        description.split(separator: " ").prefix { $0.first?.isNumber == false }.joined(separator: " ")
    }
    /// The rows that the statement read or changed.
    public var rows: UInt64? { description.split(separator: " ").last.flatMap { UInt64($0) } }
}

/// The fields of an error or a notice.
public struct PostgreSQLNotice: Sendable, Hashable {
    /// Values by their one-letter keys.
    public let fields: [Character: String]
    /// In English if the server sends that field, otherwise in its language.
    public var severity: String? { fields["V"] ?? fields["S"] }
    /// The SQLSTATE code.
    public var code: String? { fields["C"] }
    public var message: String? { fields["M"] }
    public var detail: String? { fields["D"] }
    public var hint: String? { fields["H"] }

    init(_ reader: inout ByteReader) throws {
        var fields: [Character: String] = [:]
        while case let key = try reader.readUInt8(), key != 0 {
            fields[Character(UnicodeScalar(key))] = try reader.readZeroTerminatedText()
        }
        self.fields = fields
    }
}

/// A message of the streaming replication protocol. Times are microseconds since 2000.
public enum PostgreSQLReplicationMessage: Sendable, Hashable {
    case walData(start: UInt64, end: UInt64, time: UInt64, Data)
    case keepalive(end: UInt64, time: UInt64, needsReply: Bool)
    case standbyStatus(written: UInt64, flushed: UInt64, applied: UInt64, time: UInt64, needsReply: Bool)
    case hotStandbyFeedback(time: UInt64, xmin: UInt32, epoch: UInt32)

    init(_ body: Data) throws {
        var reader = ByteReader(body)
        switch Character(UnicodeScalar(try reader.readUInt8())) {
        case "w":
            self = .walData(
                start: try reader.readUInt64(), end: try reader.readUInt64(), time: try reader.readUInt64(),
                reader.readRemaining())
        case "k":
            self = .keepalive(
                end: try reader.readUInt64(), time: try reader.readUInt64(), needsReply: try reader.readUInt8() == 1)
        case "r":
            self = .standbyStatus(
                written: try reader.readUInt64(), flushed: try reader.readUInt64(), applied: try reader.readUInt64(),
                time: try reader.readUInt64(), needsReply: try reader.readUInt8() == 1)
        case "h":
            self = .hotStandbyFeedback(
                time: try reader.readUInt64(), xmin: try reader.readUInt32(), epoch: try reader.readUInt32())
        default: throw DecodingError.malformed("Unknown replication message")
        }
    }
}
