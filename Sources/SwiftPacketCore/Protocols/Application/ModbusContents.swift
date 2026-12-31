import Foundation

// MARK: - Contents of Modbus messages (Modbus Application Protocol 1.1b3)

/// What a Modbus message asks or answers. The same bytes mean different things in a
/// request and in its answer, so the reader must know which one it has.
public enum ModbusBody: Sendable, Hashable {
    /// A range of coils, inputs or registers to read, or that was written.
    case range(start: UInt16, count: UInt16)
    /// Bits, eight to a byte with the first in the lowest place.
    case bits(Data)
    case registers([UInt16])
    /// The value of a coil is `0xFF00` for on and zero for off.
    case writeSingle(address: UInt16, value: UInt16)
    case writeCoils(start: UInt16, count: UInt16, Data)
    case writeRegisters(start: UInt16, [UInt16])
    case maskWrite(address: UInt16, and: UInt16, or: UInt16)
    case readWrite(readStart: UInt16, readCount: UInt16, writeStart: UInt16, [UInt16])
    case fifoQueue(address: UInt16)
    case exceptionStatus(UInt8)
    case diagnostic(ModbusDiagnostic, Data)
    case eventCounter(status: UInt16, count: UInt16)
    case eventLog(status: UInt16, eventCount: UInt16, messageCount: UInt16, events: Data)
    /// The identifier and what the vendor adds.
    case serverID(Data)
    case fileRequests([FileRecord])
    /// The registers of each group that was read.
    case fileContents([[UInt16]])
    case fileWrites([FileRecord])
    case identificationRequest(level: UInt8, object: UInt8)
    case identification(Identification)
    /// CANopen (13) or another interface inside Modbus.
    case encapsulated(type: UInt8, Data)
    /// A request without fields.
    case empty
    case exception(ModbusException)
    /// A function that this library does not know.
    case other(Data)

    public struct FileRecord: Sendable, Hashable {
        public let file: UInt16
        public let record: UInt16
        public let count: UInt16
        /// Empty in a request to read.
        public let registers: [UInt16]
    }

    public struct Identification: Sendable, Hashable {
        /// 1 basic, 2 regular, 3 extended and 4 one object.
        public let level: UInt8
        public let conformity: UInt8
        /// The object to ask for next, if not all of them fit.
        public let nextObject: UInt8?
        public let objects: [UInt8: String]
    }
}

/// Why a device refuses a request (section 7).
public struct ModbusException: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public var name: String? {
        [
            1: "ILLEGAL_FUNCTION", 2: "ILLEGAL_DATA_ADDRESS", 3: "ILLEGAL_DATA_VALUE", 4: "SERVER_DEVICE_FAILURE",
            5: "ACKNOWLEDGE", 6: "SERVER_DEVICE_BUSY", 8: "MEMORY_PARITY_ERROR", 10: "GATEWAY_PATH_UNAVAILABLE",
            11: "GATEWAY_TARGET_FAILED",
        ][rawValue]
    }
    public var description: String { name ?? "EXCEPTION-\(rawValue)" }
}

/// What a diagnostic function does (section 6.8).
public struct ModbusDiagnostic: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public var name: String? {
        [
            0: "Return Query Data", 1: "Restart Communications", 2: "Return Diagnostic Register",
            3: "Change ASCII Input Delimiter", 4: "Force Listen Only Mode", 10: "Clear Counters",
            11: "Return Bus Message Count", 12: "Return Bus Communication Error Count",
            13: "Return Bus Exception Error Count", 14: "Return Server Message Count",
            15: "Return Server No Response Count", 16: "Return Server NAK Count", 17: "Return Server Busy Count",
            18: "Return Bus Character Overrun Count", 20: "Clear Overrun Counter",
        ][rawValue]
    }
    public var description: String { name ?? "Diagnostic-\(rawValue)" }
}

extension ModbusTCPMessage {
    /// The function without the mark of a refusal.
    public var function: UInt8 { functionCode & 0x7F }
    public var isException: Bool { functionCode & 0x80 != 0 }

    /// The name of the function, for one of the specification.
    public var functionName: String? { Self.names[function] }
    private static let names: [UInt8: String] = [
        1: "READ_COILS", 2: "READ_DISCRETE_INPUTS", 3: "READ_HOLDING_REGISTERS", 4: "READ_INPUT_REGISTERS",
        5: "WRITE_SINGLE_COIL", 6: "WRITE_SINGLE_REGISTER", 7: "READ_EXCEPTION_STATUS", 8: "DIAGNOSTICS",
        11: "GET_COMM_EVENT_COUNTER", 12: "GET_COMM_EVENT_LOG", 15: "WRITE_MULTIPLE_COILS",
        16: "WRITE_MULTIPLE_REGISTERS", 17: "REPORT_SERVER_ID", 20: "READ_FILE_RECORD", 21: "WRITE_FILE_RECORD",
        22: "MASK_WRITE_REGISTER", 23: "READ_WRITE_MULTIPLE_REGISTERS", 24: "READ_FIFO_QUEUE",
        43: "ENCAPSULATED_INTERFACE",
    ]

    /// The fields of the message. `nil` if it does not have the format of its function.
    public func body(isRequest: Bool) -> ModbusBody? {
        try? read(isRequest: isRequest)
    }

    private func read(isRequest: Bool) throws -> ModbusBody {
        var reader = ByteReader(data)
        func word() throws -> UInt16 { try reader.readUInt16() }
        func byte() throws -> UInt8 { try reader.readUInt8() }
        func words(_ bytes: Data) throws -> [UInt16] {
            guard bytes.count % 2 == 0 else { throw DecodingError.malformed("half a Modbus register") }
            var list = ByteReader(bytes)
            return try (0..<bytes.count / 2).map { _ in try list.readUInt16() }
        }
        /// The bytes after a length of one byte.
        func counted() throws -> Data { try reader.readBytes(Int(try byte())) }

        let body: ModbusBody
        if isException {
            body = .exception(ModbusException(rawValue: try byte()))
        } else {
            switch (functionCode, isRequest) {
            case (1...4, true), (15...16, false): body = .range(start: try word(), count: try word())
            case (1...2, false): body = .bits(try counted())
            case (3...4, false), (23, false): body = .registers(try words(try counted()))
            case (5...6, _): body = .writeSingle(address: try word(), value: try word())
            case (7, true), (11...12, true), (17, true): body = .empty
            case (7, false): body = .exceptionStatus(try byte())
            case (8, _): body = .diagnostic(ModbusDiagnostic(rawValue: try word()), reader.readRemaining())
            case (11, false): body = .eventCounter(status: try word(), count: try word())
            case (12, false):
                var log = ByteReader(try counted())
                body = .eventLog(
                    status: try log.readUInt16(), eventCount: try log.readUInt16(),
                    messageCount: try log.readUInt16(), events: log.readRemaining())
            case (15, true): body = .writeCoils(start: try word(), count: try word(), try counted())
            case (16, true):
                let (start, count, values) = (try word(), try word(), try words(try counted()))
                guard values.count == Int(count) else { throw DecodingError.malformed("Modbus register count") }
                body = .writeRegisters(start: start, values)
            case (17, false): body = .serverID(try counted())
            case (20, true), (21, _):
                var list = ByteReader(try counted())
                var records: [ModbusBody.FileRecord] = []
                while !list.isAtEnd {
                    guard try list.readUInt8() == 6 else { throw DecodingError.malformed("Modbus file reference") }
                    let (file, record, count) = (
                        try list.readUInt16(), try list.readUInt16(), try list.readUInt16()
                    )
                    let values = functionCode == 21 ? try words(try list.readBytes(Int(count) * 2)) : []
                    records.append(.init(file: file, record: record, count: count, registers: values))
                }
                body = functionCode == 20 ? .fileRequests(records) : .fileWrites(records)
            case (20, false):
                var list = ByteReader(try counted())
                var groups: [[UInt16]] = []
                while !list.isAtEnd {
                    var group = ByteReader(try list.readBytes(Int(try list.readUInt8())))
                    guard try group.readUInt8() == 6 else { throw DecodingError.malformed("Modbus file reference") }
                    groups.append(try words(group.readRemaining()))
                }
                body = .fileContents(groups)
            case (22, _): body = .maskWrite(address: try word(), and: try word(), or: try word())
            case (23, true):
                let (readStart, readCount, writeStart) = (try word(), try word(), try word())
                let count = try word()
                let values = try words(try counted())
                guard values.count == Int(count) else { throw DecodingError.malformed("Modbus register count") }
                body = .readWrite(readStart: readStart, readCount: readCount, writeStart: writeStart, values)
            case (24, true): body = .fifoQueue(address: try word())
            case (24, false):
                var queue = ByteReader(try reader.readBytes(Int(try word())))
                let values = try words(try queue.readBytes(Int(try queue.readUInt16()) * 2))
                body = .registers(values)
            case (43, _):
                let type = try byte()
                guard type == 14 else {
                    body = .encapsulated(type: type, reader.readRemaining())
                    break
                }
                let level = try byte()
                if isRequest {
                    body = .identificationRequest(level: level, object: try byte())
                    break
                }
                let (conformity, more, next, count) = (try byte(), try byte(), try byte(), try byte())
                var objects: [UInt8: String] = [:]
                for _ in 0..<count {
                    let id = try byte()
                    objects[id] = String(decoding: try counted(), as: UTF8.self)
                }
                body = .identification(
                    .init(level: level, conformity: conformity, nextObject: more == 0xFF ? next : nil, objects: objects))
            default: body = .other(reader.readRemaining())
            }
        }
        guard reader.isAtEnd else { throw DecodingError.malformed("bytes after a Modbus message") }
        return body
    }
}
