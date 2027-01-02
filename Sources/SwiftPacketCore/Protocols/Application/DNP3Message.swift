import Foundation

// MARK: - DNP3 application layer (IEEE 1815-2012, clauses 4 and 11)

/// A fragment of the application layer: a request, or a part of a response.
public struct DNP3Message: Sendable, Hashable {
    /// The addresses of the stations.
    public let source: UInt16
    public let destination: UInt16
    public let control: UInt8
    public let function: DNP3Function
    /// What a device says about itself in every response. `nil` in a request.
    public let indications: DNP3Indications?
    /// The object headers and their data.
    public let body: Data

    /// `nil` if the bytes end within the header.
    public init?(_ bytes: Data, source: UInt16, destination: UInt16) {
        var reader = ByteReader(bytes)
        guard let control = try? reader.readUInt8(), let code = try? reader.readUInt8() else { return nil }
        function = DNP3Function(rawValue: code)
        if function.isResponse {
            guard let value = try? reader.readUInt16() else { return nil }
            indications = DNP3Indications(rawValue: value)
        } else {
            indications = nil
        }
        (self.source, self.destination, self.control) = (source, destination, control)
        body = reader.readRemaining()
    }

    public var isFirst: Bool { control & 0x80 != 0 }
    public var isLast: Bool { control & 0x40 != 0 }
    /// Whether the sender wants a confirmation.
    public var needsConfirmation: Bool { control & 0x20 != 0 }
    public var isUnsolicited: Bool { control & 0x10 != 0 }
    /// An answer has the number of its request.
    public var sequence: UInt8 { control & 0x0F }

    /// The objects that the message names, and whether these are all of them. Reading
    /// stops at an object whose size is not known.
    public var objects: (list: [DNP3Object], isComplete: Bool) { DNP3Object.read(body, of: function) }
}

/// What a message asks for or answers (table 4-2).
public struct DNP3Function: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let confirm = Self(rawValue: 0)
    public static let read = Self(rawValue: 1)
    public static let write = Self(rawValue: 2)
    public static let select = Self(rawValue: 3)
    public static let operate = Self(rawValue: 4)
    public static let directOperate = Self(rawValue: 5)
    public static let authenticationRequest = Self(rawValue: 32)
    public static let response = Self(rawValue: 129)
    public static let unsolicitedResponse = Self(rawValue: 130)
    public static let authenticationResponse = Self(rawValue: 131)

    public var isResponse: Bool { rawValue >= 0x80 }
    /// Whether a device answers this. It does not answer a confirmation, nor the
    /// requests that say so in their name.
    public var hasAnswer: Bool { ![0, 6, 8, 10, 12, 33].contains(rawValue) }

    public var name: String? {
        switch rawValue {
        case 0..<34: Self.requests[Int(rawValue)]
        case 129: "RESPONSE"
        case 130: "UNSOLICITED_RESPONSE"
        case 131: "AUTHENTICATE_RESP"
        default: nil
        }
    }
    public var description: String { name ?? "FUNCTION_\(rawValue)" }
    private static let requests = [
        "CONFIRM", "READ", "WRITE", "SELECT", "OPERATE", "DIRECT_OPERATE", "DIRECT_OPERATE_NR", "IMMED_FREEZE",
        "IMMED_FREEZE_NR", "FREEZE_CLEAR", "FREEZE_CLEAR_NR", "FREEZE_AT_TIME", "FREEZE_AT_TIME_NR", "COLD_RESTART",
        "WARM_RESTART", "INITIALIZE_DATA", "INITIALIZE_APPL", "START_APPL", "STOP_APPL", "SAVE_CONFIG",
        "ENABLE_UNSOLICITED", "DISABLE_UNSOLICITED", "ASSIGN_CLASS", "DELAY_MEASURE", "RECORD_CURRENT_TIME",
        "OPEN_FILE", "CLOSE_FILE", "DELETE_FILE", "GET_FILE_INFO", "AUTHENTICATE_FILE", "ABORT_FILE",
        "ACTIVATE_CONFIG", "AUTHENTICATE_REQ", "AUTHENTICATE_REQ_NR",
    ]
}

/// The internal indications of a device (clause 4.2.2.3). The first of the two bytes is the
/// higher one of the number.
public struct DNP3Indications: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let unsupportedFunction = Self(rawValue: 0x0001)
    public static let unknownObject = Self(rawValue: 0x0002)
    public static let parameterError = Self(rawValue: 0x0004)
    public static let alreadyExecuting = Self(rawValue: 0x0010)
    /// Those that say that the device did not do what the request wants.
    public static let refusals: Self = [unsupportedFunction, unknownObject, parameterError, alreadyExecuting]

    public var names: [String] {
        Self.texts.filter { rawValue & $0.0 != 0 }.map(\.1)
    }
    private static let texts: [(UInt16, String)] = [
        (0x0100, "BROADCAST"), (0x0200, "CLASS_1_EVENTS"), (0x0400, "CLASS_2_EVENTS"), (0x0800, "CLASS_3_EVENTS"),
        (0x1000, "NEED_TIME"), (0x2000, "LOCAL_CONTROL"), (0x4000, "DEVICE_TROUBLE"), (0x8000, "DEVICE_RESTART"),
        (0x0001, "NO_FUNC_CODE_SUPPORT"), (0x0002, "OBJECT_UNKNOWN"), (0x0004, "PARAMETER_ERROR"),
        (0x0008, "EVENT_BUFFER_OVERFLOW"), (0x0010, "ALREADY_EXECUTING"), (0x0020, "CONFIG_CORRUPT"),
    ]
}

/// An object header (clause 4.2.2.7) with the data behind it.
public struct DNP3Object: Sendable, Hashable {
    /// Which points of a device the header is about.
    public enum Points: Sendable, Hashable {
        case all
        case count(UInt32)
        case range(UInt32, UInt32)
    }

    /// The kind of point, such as 30 for analog inputs, and its format.
    public let group: UInt8
    public let variation: UInt8
    public let qualifier: UInt8
    public let points: Points
    /// The data of all points, with the index or the size before each. Empty if the message
    /// only names them.
    public let data: Data

    /// Each point whose data takes whole bytes: its index, if it has one, and its value.
    /// Empty for packed bits.
    public struct Item: Sendable, Hashable {
        public let index: UInt32?
        public let value: Data
    }
    public let items: [Item]

    fileprivate static func read(_ body: Data, of function: DNP3Function) -> ([DNP3Object], Bool) {
        var reader = ByteReader(body)
        var objects: [DNP3Object] = []
        while !reader.isAtEnd {
            guard let object = try? DNP3Object(&reader, of: function) else { return (objects, false) }
            objects.append(object)
        }
        return (objects, true)
    }

    private init(_ reader: inout ByteReader, of function: DNP3Function) throws {
        (group, variation, qualifier) = (try reader.readUInt8(), try reader.readUInt8(), try reader.readUInt8())
        func number(_ size: Int) throws -> UInt32 { UInt32(try reader.readUnsignedLE(size)) }
        let count: Int
        switch qualifier & 0x0F {
        case let code where code < 6:
            // Codes 3 to 5 are addresses in the memory of the device.
            let size = 1 << Int(code % 3)
            let (first, last) = (try number(size), try number(size))
            guard last >= first else { throw DecodingError.malformed("DNP3 range") }
            points = .range(first, last)
            count = Int(last - first) + 1
        case 6:
            points = .all
            count = 0
        case let code where (7...9).contains(code) || code == 11:
            let value = try number(code == 11 ? 1 : 1 << Int(code - 7))
            points = .count(value)
            count = Int(value)
        default: throw DecodingError.malformed("DNP3 qualifier")
        }
        let prefix = Int(qualifier >> 4 & 7)
        let prefixBytes = [0, 1, 2, 4, 1, 2, 4, 0][prefix]
        guard prefix < 7 else { throw DecodingError.malformed("DNP3 qualifier") }
        let sizesItems = prefix > 3
        let start = reader
        var items: [Item] = []
        let firstIndex: UInt32? = if case .range(let first, _) = points { first } else { nil }
        let hasValues = !sizesItems && Self.hasData(function, group)
        // An attribute of the device has its type and its length before its value.
        let isAttribute = hasValues && group == 0
        guard let bits = hasValues && !isAttribute ? Self.bits(group, variation) : 0 else {
            throw DecodingError.malformed("DNP3 object of unknown size")
        }
        if bits % 8 != 0 {
            guard prefixBytes == 0 else { throw DecodingError.malformed("DNP3 bits with an index") }
            try reader.skip((count * bits + 7) / 8)
        } else if prefixBytes > 0 || isAttribute || bits > 0 {
            // Each takes a byte at least, so the size of the message limits their number.
            for offset in 0..<count {
                let lead = prefixBytes > 0 ? try number(prefixBytes) : nil
                var size = sizesItems ? Int(lead ?? 0) : bits / 8
                if isAttribute {
                    var ahead = reader
                    _ = try ahead.readUInt8()
                    size = 2 + Int(try ahead.readUInt8())
                }
                let index = sizesItems ? nil : lead ?? firstIndex.map { $0 &+ UInt32(truncatingIfNeeded: offset) }
                items.append(Item(index: index, value: try reader.readBytes(size)))
            }
        }
        self.items = items
        var rest = start
        data = try rest.readBytes(start.remaining - reader.remaining)
    }

    /// Whether values follow the headers of a message. Most requests only name points.
    private static func hasData(_ function: DNP3Function, _ group: UInt8) -> Bool {
        switch function.rawValue {
        case 2...6, 0x80...: true
        case 11, 12: group == 50
        case 32, 33: group == 120
        default: false
        }
    }

    /// The bits of one point. `nil` if they are not known.
    private static func bits(_ group: UInt8, _ variation: UInt8) -> Int? {
        switch (group, variation) {
        case (1, 1), (10, 1), (12, 3), (80, 1): return 1
        case (3, 1): return 2
        case (60, 1...4): return 0
        // The variation of a text is its length.
        case (110...113, 1...): return Int(variation) * 8
        default:
            guard variation > 0, let sizes = bytes[group], Int(variation) <= sizes.count else { return nil }
            let size = sizes[Int(variation) - 1]
            return size == 0 ? nil : size * 8
        }
    }
    /// The bytes of each variation from 1 on (annex A). Zero stands for one of another kind.
    private static let bytes: [UInt8: [Int]] = {
        let counterEvents = [5, 3, 5, 3, 11, 9, 11, 9]
        let analogEvents = [5, 3, 11, 9, 5, 9, 11, 15]
        return [
            1: [0, 1], 2: [1, 7, 3], 3: [0, 1], 4: [1, 7, 3], 10: [0, 1], 11: [1, 7], 12: [11, 11], 13: [1, 7],
            20: [5, 3, 5, 3, 4, 2, 4, 2], 21: [5, 3, 5, 3, 11, 9, 11, 9, 4, 2, 4, 2], 22: counterEvents,
            23: counterEvents, 30: [5, 3, 4, 2, 5, 9], 31: [5, 3, 11, 9, 4, 2, 5, 9], 32: analogEvents, 33: analogEvents,
            34: [2, 4, 4], 40: [5, 3, 5, 9], 41: [5, 3, 5, 9], 42: analogEvents, 43: analogEvents, 50: [6, 10, 6, 11],
            51: [6, 6], 52: [2, 2], 101: [2, 4, 8], 102: [1], 120: [0, 0, 6, 2], 121: [7], 122: [7, 13],
        ]
    }()
}

// MARK: - Values

extension DNP3Object {
    /// A command to a relay (group 12, variation 1).
    public struct RelayCommand: Sendable, Hashable {
        public let index: UInt32?
        public let code: UInt8
        /// How often, and for how many milliseconds.
        public let count: UInt8
        public let onTime: UInt32
        public let offTime: UInt32
        public let status: DNP3CommandStatus

        /// Such as `LATCH_ON`, with `CLOSE` or `TRIP` before it if the code selects one of two relays.
        public var operation: String {
            let kind = ["NUL", "PULSE_ON", "PULSE_OFF", "LATCH_ON", "LATCH_OFF"]
            let base = Int(code & 0x0F) < kind.count ? kind[Int(code & 0x0F)] : "OPERATION_\(code & 0x0F)"
            return ["", "CLOSE_", "TRIP_", "RESERVED_"][Int(code >> 6)] + base
        }
    }

    public var relayCommands: [RelayCommand] {
        guard group == 12, variation == 1 else { return [] }
        return items.compactMap { item in
            var reader = ByteReader(item.value)
            guard let code = try? reader.readUInt8(), let count = try? reader.readUInt8(),
                let onTime = try? reader.readUInt32LE(), let offTime = try? reader.readUInt32LE(),
                let status = try? reader.readUInt8()
            else { return nil }
            return RelayCommand(
                index: item.index, code: code, count: count, onTime: onTime, offTime: offTime,
                status: DNP3CommandStatus(rawValue: status & 0x7F))
        }
    }

    /// A new value for an analog output (group 41).
    public struct SetPoint: Sendable, Hashable {
        public let index: UInt32?
        public let value: Double
        public let status: DNP3CommandStatus
    }

    public var setPoints: [SetPoint] {
        guard group == 41 else { return [] }
        return items.compactMap { item in
            var reader = ByteReader(item.value)
            let value: Double?
            switch variation {
            case 1: value = (try? reader.readUInt32LE()).map { Double(Int32(bitPattern: $0)) }
            case 2: value = (try? reader.readUInt16LE()).map { Double(Int16(bitPattern: $0)) }
            case 3: value = (try? reader.readUInt32LE()).map { Double(Float(bitPattern: $0)) }
            case 4: value = (try? reader.readUnsignedLE(8)).map { Double(bitPattern: $0) }
            default: value = nil
            }
            guard let value, let status = try? reader.readUInt8() else { return nil }
            return SetPoint(index: item.index, value: value, status: DNP3CommandStatus(rawValue: status & 0x7F))
        }
    }

    /// Milliseconds since 1970 (group 50, variations 1 and 3).
    public var times: [UInt64] {
        guard group == 50, variation == 1 || variation == 3 else { return [] }
        return items.compactMap { item in
            var reader = ByteReader(item.value)
            return try? reader.readUnsignedLE(6)
        }
    }

    /// What a message about a file says (group 70).
    public enum File: Sendable, Hashable {
        /// A login. The password is there too, in clear text.
        case login(user: String, password: String)
        case command(name: String, size: UInt32, mode: UInt16)
        case status(handle: UInt32, size: UInt32, code: UInt8)
        /// A block of the file, and whether it is the last.
        case block(handle: UInt32, number: UInt32, isLast: Bool, Data)
        case blockStatus(handle: UInt32, number: UInt32, code: UInt8)
        /// An entry of a directory.
        case description(name: String, size: UInt32, isDirectory: Bool)
    }

    public var files: [File] {
        group == 70 ? items.compactMap { try? Self.file($0.value, variation) } : []
    }

    private static func file(_ data: Data, _ variation: UInt8) throws -> File? {
        var reader = ByteReader(data)
        /// A text at a distance from the start of the object.
        func text(_ offset: UInt16, _ size: UInt16) throws -> String {
            var copy = ByteReader(data)
            try copy.skip(Int(offset))
            return String(decoding: try copy.readBytes(Int(size)), as: UTF8.self)
        }
        func word() throws -> UInt16 { try reader.readUInt16LE() }
        func long() throws -> UInt32 { try reader.readUInt32LE() }
        switch variation {
        case 2:
            let (user, password) = ((try word(), try word()), (try word(), try word()))
            return .login(user: try text(user.0, user.1), password: try text(password.0, password.1))
        case 3:
            let name = (try word(), try word())
            try reader.skip(6 + 2 + 4)  // when it was created, who may use it, and the key of the login
            return .command(name: try text(name.0, name.1), size: try long(), mode: try word())
        case 4:
            let (handle, size) = (try long(), try long())
            try reader.skip(4)
            return .status(handle: handle, size: size, code: try reader.readUInt8())
        case 5, 6:
            let (handle, number) = (try long(), try long())
            if variation == 6 {
                return .blockStatus(handle: handle, number: number & 0x7FFF_FFFF, code: try reader.readUInt8())
            }
            return .block(
                handle: handle, number: number & 0x7FFF_FFFF, isLast: number >> 31 == 1, reader.readRemaining())
        case 7:
            let (name, kind) = ((try word(), try word()), try word())
            return .description(name: try text(name.0, name.1), size: try long(), isDirectory: kind == 0)
        default: return nil
        }
    }

    /// Why a side does not accept a proof of the other (group 120, variation 7).
    public var securityErrors: [DNP3SecurityError] {
        guard group == 120, variation == 7 else { return [] }
        return items.compactMap { item in
            var reader = ByteReader(item.value)
            // The number of the challenge, the user and the association come first.
            guard (try? reader.skip(8)) != nil, let code = try? reader.readUInt8() else { return nil }
            return DNP3SecurityError(rawValue: code)
        }
    }

    /// Texts of a device (groups 110 and 111), and those of its attributes (group 0).
    public var texts: [String] {
        switch group {
        case 110, 111: items.map { String(decoding: $0.value, as: UTF8.self) }
        // The first byte says that the value is a text.
        case 0: items.filter { $0.value.first == 1 }.map { String(decoding: $0.value.dropFirst(2), as: UTF8.self) }
        default: []
        }
    }
}

/// Whether a device did what a command wants (table 11-7).
public struct DNP3CommandStatus: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public var name: String? {
        [
            0: "SUCCESS", 1: "TIMEOUT", 2: "NO_SELECT", 3: "FORMAT_ERROR", 4: "NOT_SUPPORTED", 5: "ALREADY_ACTIVE",
            6: "HARDWARE_ERROR", 7: "LOCAL", 8: "TOO_MANY_OBJS", 9: "NOT_AUTHORIZED", 10: "AUTOMATION_INHIBIT",
            11: "PROCESSING_LIMITED", 12: "OUT_OF_RANGE", 13: "DOWNSTREAM_LOCAL", 14: "ALREADY_COMPLETE",
            15: "BLOCKED", 16: "CANCELLED", 17: "BLOCKED_OTHER_MASTER", 18: "DOWNSTREAM_FAIL", 126: "NON_PARTICIPATING",
        ][rawValue]
    }
    public var description: String { name ?? "STATUS_\(rawValue)" }
}

/// What became of a request about a file (group 70, variations 4 and 6).
public struct DNP3FileStatus: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public var name: String? {
        [
            0: "SUCCESS", 1: "PERMISSION_DENIED", 2: "INVALID_MODE", 3: "FILE_NOT_FOUND", 4: "FILE_LOCKED",
            5: "TOO_MANY_OPEN", 6: "INVALID_HANDLE", 7: "WRITE_BLOCK_SIZE", 8: "COMM_LOST", 9: "CANNOT_ABORT",
        ][rawValue]
    }
    public var description: String { name ?? "FILE_STATUS_\(rawValue)" }
}

/// An error of the secure authentication.
public struct DNP3SecurityError: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public var name: String? {
        [
            1: "AUTHENTICATION_FAILED", 4: "AGGRESSIVE_MODE_NOT_SUPPORTED", 5: "MAC_NOT_SUPPORTED",
            6: "KEY_WRAP_NOT_SUPPORTED", 7: "AUTHORIZATION_FAILED", 11: "UNKNOWN_USER",
        ][rawValue]
    }
    public var description: String { name ?? "SECURITY_ERROR_\(rawValue)" }
}
