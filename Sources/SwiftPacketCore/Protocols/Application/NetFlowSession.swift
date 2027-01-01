import Foundation

/// The value of a field in a flow record (RFC 7012 §3.1).
public enum NetFlowValue: Sendable, Hashable {
    case unsigned(UInt64)
    case signed(Int64)
    case float(Double)
    case boolean(Bool)
    case text(String)
    case ipv4(IPv4Address)
    case ipv6(IPv6Address)
    case mac(MACAddress)
    /// Nanoseconds since 1970.
    case time(Int64)
    /// Several values of one element (RFC 6313).
    case list([NetFlowValue])
    /// Records inside a record (RFC 6313).
    case records([NetFlowRecord])
    /// The field has no known type, or a length that does not fit its type.
    case bytes(Data)
}

/// A flow, or facts about the exporter, as a template describes it.
public struct NetFlowRecord: Sendable, Hashable {
    public struct Field: Sendable, Hashable {
        public let element: UInt16
        /// The company that defined the element. Nil for those of IANA.
        public let enterprise: UInt32?
        /// The name in the registry of IANA.
        public let name: String?
        /// Whether the value belongs to the other direction of the flow (RFC 5103).
        public let isReverse: Bool
        public let value: NetFlowValue
    }
    public let templateID: UInt16
    public let fields: [Field]
    /// How many of the first fields name what an options record is about. Zero for flows.
    public let scopeCount: Int
    public var isOptions: Bool { scopeCount > 0 }

    /// The value of the forward direction.
    public subscript(name: String) -> NetFlowValue? { fields.first { $0.name == name && !$0.isReverse }?.value }
    public func reverse(_ name: String) -> NetFlowValue? { fields.first { $0.name == name && $0.isReverse }?.value }
}

/// The form of the records in a set (RFC 3954 §5.2, RFC 7011 §3.4).
public struct NetFlowTemplate: Sendable, Hashable {
    public struct Field: Sendable, Hashable {
        public let element: UInt16
        public let enterprise: UInt32?
        /// Nil if each record tells the length.
        public let length: Int?
    }
    public let id: UInt16
    public let fields: [Field]
    public let scopeCount: Int
    /// The scopes of NetFlow 9 have numbers of their own.
    let isIPFIX: Bool
    public var isOptions: Bool { scopeCount > 0 }
}

/// Everything in one message of NetFlow 9 or IPFIX.
public struct NetFlowContents: Sendable, Hashable {
    public var templates: [NetFlowTemplate] = []
    /// The numbers of templates that the exporter took back.
    public var withdrawnTemplates: [UInt16] = []
    public var records: [NetFlowRecord] = []
    /// The numbers of sets whose template the session has not seen.
    public var unknownSets: [UInt16] = []
    /// How many messages (NetFlow 9) or records (IPFIX) are missing before this message. Nil if the
    /// session cannot tell.
    public var missedCount: UInt32?
}

/// Reads the records of one exporter with the templates that it sent before.
public struct NetFlowSession: Sendable {
    private struct Key: Hashable { let domain: UInt32, id: UInt16 }
    private var templates: [Key: NetFlowTemplate] = [:]
    private var expected: [UInt32: UInt32] = [:]
    /// The company number that marks elements of the other direction (RFC 5103 §6.1).
    private static let reverseEnterprise: UInt32 = 29305

    public init() {}

    public func template(_ id: UInt16, domain: UInt32) -> NetFlowTemplate? { templates[Key(domain: domain, id: id)] }

    /// How many templates are known. They take memory until the exporter withdraws them.
    public var templateCount: Int { templates.count }

    /// Reads what follows the header of a message. NetFlow 5 has no templates, and its records are in
    /// ``NetFlow/records``.
    public mutating func receive(_ message: NetFlow) throws -> NetFlowContents {
        var contents = NetFlowContents()
        let isIPFIX = message.version == 10
        let domain = message.observationDomainID ?? UInt32(message.engine ?? 0)
        if let next = expected[domain] { contents.missedCount = message.flowSequence &- next }
        guard isIPFIX || message.version == 9 else {
            expected[domain] = message.flowSequence &+ UInt32(message.count)
            return contents
        }
        var data = message.layerContents
        if let length = message.messageLength { data = data.prefix(Int(length)) }
        var reader = ByteReader(data)
        try reader.skip(isIPFIX ? 16 : 20)
        while reader.remaining >= 4 {
            let id = try reader.readUInt16()
            let length = Int(try reader.readUInt16())
            guard length >= 4 else { throw DecodingError.malformed("A flow set is shorter than its header") }
            var body = ByteReader(try reader.readBytes(length - 4))
            switch id {
            case isIPFIX ? 2 : 0: try readTemplates(&body, domain, isIPFIX, isOptions: false, &contents)
            case isIPFIX ? 3 : 1: try readTemplates(&body, domain, isIPFIX, isOptions: true, &contents)
            case 256...:
                guard let template = templates[Key(domain: domain, id: id)] else {
                    contents.unknownSets.append(id)
                    continue
                }
                contents.records += try records(&body, template, domain, depth: 0)
            default: contents.unknownSets.append(id)
            }
        }
        // IPFIX counts records, so an unread set hides the next number.
        if isIPFIX {
            expected[domain] = contents.unknownSets.isEmpty ? message.flowSequence &+ UInt32(contents.records.count) : nil
        } else {
            expected[domain] = message.flowSequence &+ 1
        }
        return contents
    }

    private mutating func readTemplates(
        _ reader: inout ByteReader, _ domain: UInt32, _ isIPFIX: Bool, isOptions: Bool, _ contents: inout NetFlowContents
    ) throws {
        while reader.remaining >= 4 {
            let id = try reader.readUInt16()
            // Zeros fill the set.
            if id == 0 { break }
            var (count, scopeCount) = (Int(try reader.readUInt16()), 0)
            if isIPFIX, count == 0 {
                contents.withdrawnTemplates.append(id)
                // The number of the set stands for all templates of its kind.
                if id == 2 || id == 3 {
                    templates = templates.filter { $0.key.domain != domain || $0.value.isOptions != (id == 3) }
                } else {
                    templates[Key(domain: domain, id: id)] = nil
                }
                continue
            }
            guard id >= 256 else { throw DecodingError.invalidValue(field: "flow template ID", value: UInt64(id)) }
            if isOptions {
                let second = Int(try reader.readUInt16())
                if isIPFIX {
                    scopeCount = second
                } else {
                    // NetFlow 9 gives the lengths of both lists in bytes.
                    scopeCount = count / 4
                    count = (count + second) / 4
                }
                guard scopeCount > 0, scopeCount <= count else { throw DecodingError.malformed("An options template needs a scope") }
            }
            var fields = [NetFlowTemplate.Field]()
            for _ in 0..<count {
                let element = try reader.readUInt16()
                let length = try reader.readUInt16()
                let hasEnterprise = isIPFIX && element & 0x8000 != 0
                let enterprise = hasEnterprise ? try reader.readUInt32() : nil
                fields.append(.init(
                    element: hasEnterprise ? element & 0x7FFF : element, enterprise: enterprise,
                    length: isIPFIX && length == 0xFFFF ? nil : Int(length)))
            }
            let template = NetFlowTemplate(id: id, fields: fields, scopeCount: scopeCount, isIPFIX: isIPFIX)
            contents.templates.append(template)
            templates[Key(domain: domain, id: id)] = template
        }
    }

    private func records(_ reader: inout ByteReader, _ template: NetFlowTemplate, _ domain: UInt32, depth: Int) throws -> [NetFlowRecord] {
        let minimum = template.fields.reduce(0) { $0 + ($1.length ?? 1) }
        guard minimum > 0 else { return [] }
        var result = [NetFlowRecord]()
        // What is shorter than a record fills the set.
        while reader.remaining >= minimum {
            var fields = [NetFlowRecord.Field]()
            fields.reserveCapacity(template.fields.count)
            for (index, field) in template.fields.enumerated() {
                let bytes = try reader.readBytes(try field.length ?? Self.variableLength(&reader))
                let isReverse = field.enterprise == Self.reverseEnterprise
                let known: (type: Character, name: String)?
                if index < template.scopeCount, !template.isIPFIX {
                    known = Self.scopes[field.element]
                } else {
                    known = field.enterprise == nil || isReverse ? IPFIXRegistry.elements[field.element] : nil
                }
                fields.append(.init(
                    element: field.element, enterprise: field.enterprise, name: known?.name, isReverse: isReverse,
                    value: value(bytes, known?.type ?? "o", domain, depth)))
            }
            result.append(NetFlowRecord(templateID: template.id, fields: fields, scopeCount: template.scopeCount))
        }
        return result
    }
    /// RFC 3954 §6.1.
    private static let scopes: [UInt16: (type: Character, name: String)] = [
        1: ("o", "system"), 2: ("u", "interface"), 3: ("o", "lineCard"), 4: ("o", "cache"), 5: ("u", "template"),
    ]

    private static func variableLength(_ reader: inout ByteReader) throws -> Int {
        let short = try reader.readUInt8()
        return short < 255 ? Int(short) : Int(try reader.readUInt16())
    }

    private func value(_ bytes: Data, _ type: Character, _ domain: UInt32, _ depth: Int) -> NetFlowValue {
        let raw = NetFlowValue.bytes(bytes)
        func number() -> UInt64? { (1...8).contains(bytes.count) ? bytes.reduce(0) { $0 << 8 | UInt64($1) } : nil }
        func time(_ unit: Int64) -> NetFlowValue {
            guard let number = number(), let count = Int64(exactly: number) else { return raw }
            let (result, isOver) = count.multipliedReportingOverflow(by: unit)
            return isOver ? raw : .time(result)
        }
        var reader = ByteReader(bytes)
        switch type {
        case "u": return number().map(NetFlowValue.unsigned) ?? raw
        case "i":
            guard let number = number() else { return raw }
            let shift = UInt64(64 - bytes.count * 8)
            return .signed(Int64(bitPattern: number << shift) >> Int64(shift))
        case "f":
            guard let number = number() else { return raw }
            if bytes.count == 4 { return .float(Double(Float(bitPattern: UInt32(number)))) }
            return bytes.count == 8 ? .float(Double(bitPattern: number)) : raw
        case "b": return bytes.count == 1 && (bytes.first == 1 || bytes.first == 2) ? .boolean(bytes.first == 1) : raw
        case "s": return .text(String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: "\0")))
        case "A": return bytes.count == 4 ? (try? reader.readIPv4Address()).map(NetFlowValue.ipv4) ?? raw : raw
        case "P": return bytes.count == 16 ? (try? reader.readIPv6Address()).map(NetFlowValue.ipv6) ?? raw : raw
        case "m": return bytes.count == 6 ? (try? reader.readMACAddress()).map(NetFlowValue.mac) ?? raw : raw
        case "S": return time(1_000_000_000)
        case "L": return time(1_000_000)
        case "M", "N":
            // The form of NTP, which counts from 1900.
            guard bytes.count == 8, let number = number() else { return raw }
            let seconds = Int64(number >> 32) - 2_208_988_800
            return .time(seconds * 1_000_000_000 + Int64((number & 0xFFFF_FFFF) * 1_000_000_000 >> 32))
        case "B": return (try? basicList(&reader, domain, depth)) ?? raw
        case "T": return (try? templateList(&reader, domain, depth, isMulti: false)) ?? raw
        case "X": return (try? templateList(&reader, domain, depth, isMulti: true)) ?? raw
        default: return raw
        }
    }

    private func basicList(_ reader: inout ByteReader, _ domain: UInt32, _ depth: Int) throws -> NetFlowValue {
        guard depth < 4 else { throw DecodingError.malformed("Flow records are nested too deeply") }
        try reader.skip(1)
        let element = try reader.readUInt16()
        let length = try reader.readUInt16()
        let enterprise = element & 0x8000 != 0 ? try reader.readUInt32() : nil
        let type = enterprise == nil || enterprise == Self.reverseEnterprise ? IPFIXRegistry.elements[element & 0x7FFF]?.type : nil
        guard length > 0 else { return .list([]) }
        var result = [NetFlowValue]()
        while reader.remaining > 0 {
            let count = length == 0xFFFF ? try Self.variableLength(&reader) : Int(length)
            result.append(value(try reader.readBytes(count), type ?? "o", domain, depth + 1))
        }
        return .list(result)
    }

    private func templateList(_ reader: inout ByteReader, _ domain: UInt32, _ depth: Int, isMulti: Bool) throws -> NetFlowValue {
        guard depth < 4 else { throw DecodingError.malformed("Flow records are nested too deeply") }
        try reader.skip(1)
        var result = [NetFlowRecord]()
        repeat {
            if isMulti, reader.remaining == 0 { break }
            let id = try reader.readUInt16()
            guard let template = templates[Key(domain: domain, id: id)] else { throw DecodingError.malformed("Unknown flow template") }
            var body = reader
            if isMulti {
                let length = Int(try reader.readUInt16())
                guard length >= 4 else { throw DecodingError.malformed("A list in a flow record is too short") }
                body = ByteReader(try reader.readBytes(length - 4))
            } else {
                _ = reader.readRemaining()
            }
            result += try records(&body, template, domain, depth: depth + 1)
        } while isMulti
        return .records(result)
    }
}

extension NetFlow {
    /// Reads one IPFIX message at the start of a TCP stream or a file (RFC 7011 §10.4, RFC 5655).
    /// Returns nil if it is incomplete.
    public static func parse(stream: Data) throws -> (message: NetFlow, bytesConsumed: Int)? {
        var reader = ByteReader(stream)
        guard reader.remaining >= 4 else { return nil }
        let version = try reader.readUInt16()
        guard version == 10 else { throw DecodingError.invalidValue(field: "IPFIX version", value: UInt64(version)) }
        let length = Int(try reader.readUInt16())
        guard length >= 16 else { throw DecodingError.malformed("An IPFIX message is shorter than its header") }
        guard stream.count >= length, let message = try NetFlowDecoder().decode(Data(stream.prefix(length))).layer as? NetFlow
        else { return nil }
        return (message, length)
    }
}
