import Foundation

// MARK: - MQTT 3.1, 3.1.1 and 5 (TCP 1883)

/// The first bytes of an MQTT control packet: its type, flags and length.
///
/// A message can have 256 MB, so a reader that only needs its start can read
/// this, and skip the rest.
public struct MQTTHeader: Sendable, Hashable {
    public let kind: MQTTPacket.Kind
    /// The lower four bits of the first byte.
    public let flags: UInt8
    /// The bytes that follow this header.
    public let bodyLength: Int
    /// The bytes of this header: 2 to 5.
    public let size: Int

    public enum Reading: Sendable, Hashable {
        case header(MQTTHeader)
        /// More bytes are needed.
        case incomplete
        /// These bytes are not MQTT.
        case invalid
    }

    public static func read(_ data: Data) -> Reading {
        guard let first = data.first else { return .incomplete }
        guard let kind = MQTTPacket.Kind(rawValue: first >> 4) else { return .invalid }
        let flags = first & 0x0F
        switch kind {
        case .publish: if flags & 0x06 == 0x06 { return .invalid }
        // MQTT 3.1 sends these again with the DUP flag.
        case .pubrel, .subscribe, .unsubscribe: if flags & 0x07 != 0x02 { return .invalid }
        default: if flags != 0 { return .invalid }
        }
        var (length, size) = (0, 1)
        for byte in data.dropFirst().prefix(4) {
            length |= Int(byte & 0x7F) << (7 * (size - 1))
            size += 1
            if byte < 0x80 {
                return .header(MQTTHeader(kind: kind, flags: flags, bodyLength: length, size: size))
            }
        }
        return size == 5 ? .invalid : .incomplete
    }

    /// PUBLISH: the message was sent before.
    public var isDuplicate: Bool { flags & 0x08 != 0 }
    /// PUBLISH: how surely the message arrives, 0 to 2.
    public var qualityOfService: UInt8 { flags >> 1 & 0x03 }
    /// PUBLISH: the server keeps the message for later subscribers.
    public var isRetained: Bool { flags & 0x01 != 0 }
}

/// An MQTT control packet. What the packets after CONNECT look like depends on
/// the version that CONNECT names: 3 for MQTT 3.1, 4 for 3.1.1, and 5.
public struct MQTTPacket: Sendable, Hashable {
    public enum Kind: UInt8, Sendable, Hashable, CaseIterable {
        case connect = 1, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe
        case unsuback, pingreq, pingresp, disconnect, auth
    }

    public let header: MQTTHeader
    /// What follows the header.
    public let body: Data

    public var kind: Kind { header.kind }
    public var bytesConsumed: Int { header.size + header.bodyLength }

    /// A packet whose body may have been cut, which is enough for a PUBLISH
    /// whose message does not matter.
    public init(header: MQTTHeader, body: Data) { (self.header, self.body) = (header, body) }

    public static func parse(_ data: Data) -> MQTTPacket? {
        guard case .header(let header) = MQTTHeader.read(data), data.count - header.size >= header.bodyLength
        else { return nil }
        return MQTTPacket(header: header, body: Data(data.dropFirst(header.size).prefix(header.bodyLength)))
    }

    // MARK: Bodies

    public struct Will: Sendable, Hashable {
        public var topic: String
        public var payload: Data
        public var qualityOfService: UInt8
        public var isRetained: Bool
        public var properties: [MQTTProperty]
    }

    public struct Connect: Sendable, Hashable {
        /// `MQTT`, or `MQIsdp` before 3.1.1.
        public var protocolName: String
        public var version: UInt8
        public var startsClean: Bool
        /// In seconds.
        public var keepAlive: UInt16
        public var properties: [MQTTProperty]
        public var clientID: String
        /// What the server publishes if the client disappears.
        public var will: Will?
        public var userName: String?
        public var password: Data?
    }

    public struct ConnectAnswer: Sendable, Hashable {
        /// The server still knows the session of this client.
        public var hasSession: Bool
        public var code: UInt8
        public var properties: [MQTTProperty]
    }

    public struct Publish: Sendable, Hashable {
        /// Empty if the message has a topic alias.
        public var topic: String
        /// Not with quality of service 0.
        public var packetID: UInt16?
        public var properties: [MQTTProperty]
        public var payload: Data
        /// The bytes before the payload.
        public var payloadOffset: Int
    }

    public struct Acknowledgment: Sendable, Hashable {
        public var packetID: UInt16
        /// 0 before MQTT 5.
        public var code: UInt8
        public var properties: [MQTTProperty]
    }

    public struct Subscription: Sendable, Hashable {
        public var filter: String
        /// The lower two bits have the quality of service.
        public var options: UInt8
        public var qualityOfService: UInt8 { options & 0x03 }
    }

    public struct Subscribe: Sendable, Hashable {
        public var packetID: UInt16
        public var properties: [MQTTProperty]
        public var subscriptions: [Subscription]
    }

    public struct Unsubscribe: Sendable, Hashable {
        public var packetID: UInt16
        public var properties: [MQTTProperty]
        public var filters: [String]
    }

    /// SUBACK or UNSUBACK.
    public struct SubscribeAnswer: Sendable, Hashable {
        public var packetID: UInt16
        public var properties: [MQTTProperty]
        /// One for each topic; none in an UNSUBACK before MQTT 5.
        public var codes: [UInt8]
    }

    /// DISCONNECT or AUTH.
    public struct Reason: Sendable, Hashable {
        public var code: UInt8
        public var properties: [MQTTProperty]
    }

    public var connect: Connect? {
        guard kind == .connect else { return nil }
        var reader = ByteReader(body)
        guard let name = try? reader.readMQTTText(), name == "MQTT" || name == "MQIsdp",
            let version = try? reader.readUInt8(), let flags = try? reader.readUInt8(),
            flags & 0x01 == 0, flags & 0x18 != 0x18, let keepAlive = try? reader.readUInt16(),
            let properties = try? reader.readMQTTProperties(version), let clientID = try? reader.readMQTTText()
        else { return nil }
        var result = Connect(
            protocolName: name, version: version, startsClean: flags & 0x02 != 0, keepAlive: keepAlive,
            properties: properties, clientID: clientID)
        do {
            if flags & 0x04 != 0 {
                let properties = try reader.readMQTTProperties(version)
                result.will = Will(
                    topic: try reader.readMQTTText(), payload: try reader.readMQTTBytes(),
                    qualityOfService: flags >> 3 & 0x03, isRetained: flags & 0x20 != 0, properties: properties)
            }
            if flags & 0x80 != 0 { result.userName = try reader.readMQTTText() }
            if flags & 0x40 != 0 { result.password = try reader.readMQTTBytes() }
        } catch { return nil }
        return result
    }

    public func connectAnswer(version: UInt8) -> ConnectAnswer? {
        guard kind == .connack else { return nil }
        var reader = ByteReader(body)
        guard let flags = try? reader.readUInt8(), let code = try? reader.readUInt8(),
            let properties = try? reader.readMQTTProperties(version)
        else { return nil }
        return ConnectAnswer(hasSession: flags & 0x01 != 0, code: code, properties: properties)
    }

    public func publish(version: UInt8) -> Publish? {
        guard kind == .publish else { return nil }
        var reader = ByteReader(body)
        guard let topic = try? reader.readMQTTText() else { return nil }
        var packetID: UInt16?
        if header.qualityOfService > 0 {
            guard let id = try? reader.readUInt16() else { return nil }
            packetID = id
        }
        guard let properties = try? reader.readMQTTProperties(version) else { return nil }
        let offset = reader.bytesRead
        return Publish(
            topic: topic, packetID: packetID, properties: properties, payload: Data(reader.readRemaining()),
            payloadOffset: offset)
    }

    /// PUBACK, PUBREC, PUBREL and PUBCOMP.
    public func acknowledgment(version: UInt8) -> Acknowledgment? {
        guard [.puback, .pubrec, .pubrel, .pubcomp].contains(kind) else { return nil }
        var reader = ByteReader(body)
        guard let id = try? reader.readUInt16(), let reason = Self.reason(&reader, version) else { return nil }
        return Acknowledgment(packetID: id, code: reason.code, properties: reason.properties)
    }

    public func subscribe(version: UInt8) -> Subscribe? {
        guard kind == .subscribe else { return nil }
        var reader = ByteReader(body)
        guard let id = try? reader.readUInt16(), let properties = try? reader.readMQTTProperties(version)
        else { return nil }
        var result = Subscribe(packetID: id, properties: properties, subscriptions: [])
        while !reader.isAtEnd {
            guard let filter = try? reader.readMQTTText(), let options = try? reader.readUInt8() else { return nil }
            result.subscriptions.append(Subscription(filter: filter, options: options))
        }
        return result
    }

    public func unsubscribe(version: UInt8) -> Unsubscribe? {
        guard kind == .unsubscribe else { return nil }
        var reader = ByteReader(body)
        guard let id = try? reader.readUInt16(), let properties = try? reader.readMQTTProperties(version)
        else { return nil }
        var result = Unsubscribe(packetID: id, properties: properties, filters: [])
        while !reader.isAtEnd {
            guard let filter = try? reader.readMQTTText() else { return nil }
            result.filters.append(filter)
        }
        return result
    }

    public func subscribeAnswer(version: UInt8) -> SubscribeAnswer? {
        guard kind == .suback || kind == .unsuback else { return nil }
        var reader = ByteReader(body)
        guard let id = try? reader.readUInt16(), let properties = try? reader.readMQTTProperties(version)
        else { return nil }
        return SubscribeAnswer(packetID: id, properties: properties, codes: Array(reader.readRemaining()))
    }

    /// The reason of a DISCONNECT or an AUTH. Without one it is 0.
    public func reason(version: UInt8) -> Reason? {
        guard kind == .disconnect || kind == .auth else { return nil }
        var reader = ByteReader(body)
        return Self.reason(&reader, version)
    }

    /// A reason and the properties. Both may be left out.
    private static func reason(_ reader: inout ByteReader, _ version: UInt8) -> Reason? {
        guard version >= 5, !reader.isAtEnd, let code = try? reader.readUInt8() else {
            return Reason(code: 0, properties: [])
        }
        guard !reader.isAtEnd else { return Reason(code: code, properties: []) }
        guard let properties = try? reader.readMQTTProperties(version) else { return nil }
        return Reason(code: code, properties: properties)
    }

    /// The name of a reason of MQTT 5, as in its specification. The codes 1 and
    /// 2 are the granted quality of service.
    public static func reasonName(_ code: UInt8) -> String? { reasonNames[code] }

    /// The name of a code in a CONNACK.
    public static func connectAnswerName(_ code: UInt8, version: UInt8) -> String? {
        if version >= 5 { return reasonName(code) }
        let names = [
            "Connection Accepted", "Unacceptable protocol version", "Identifier rejected", "Server unavailable",
            "Bad user name or password", "Not authorized",
        ]
        return Int(code) < names.count ? names[Int(code)] : nil
    }

    private static let reasonNames: [UInt8: String] = [
        0x00: "Success", 0x01: "Granted QoS 1", 0x02: "Granted QoS 2", 0x04: "Disconnect with Will Message",
        0x10: "No matching subscribers", 0x11: "No subscription existed", 0x18: "Continue authentication",
        0x19: "Re-authenticate", 0x80: "Unspecified error", 0x81: "Malformed Packet", 0x82: "Protocol Error",
        0x83: "Implementation specific error", 0x84: "Unsupported Protocol Version",
        0x85: "Client Identifier not valid", 0x86: "Bad User Name or Password", 0x87: "Not authorized",
        0x88: "Server unavailable", 0x89: "Server busy", 0x8A: "Banned", 0x8B: "Server shutting down",
        0x8C: "Bad authentication method", 0x8D: "Keep Alive timeout", 0x8E: "Session taken over",
        0x8F: "Topic Filter invalid", 0x90: "Topic Name invalid", 0x91: "Packet Identifier in use",
        0x92: "Packet Identifier not found", 0x93: "Receive Maximum exceeded", 0x94: "Topic Alias invalid",
        0x95: "Packet too large", 0x96: "Message rate too high", 0x97: "Quota exceeded",
        0x98: "Administrative action", 0x99: "Payload format invalid", 0x9A: "Retain not supported",
        0x9B: "QoS not supported", 0x9C: "Use another server", 0x9D: "Server moved",
        0x9E: "Shared Subscriptions not supported", 0x9F: "Connection rate exceeded", 0xA0: "Maximum connect time",
        0xA1: "Subscription Identifiers not supported", 0xA2: "Wildcard Subscriptions not supported",
    ]
}

/// A property of MQTT 5.
public struct MQTTProperty: Sendable, Hashable {
    public enum Value: Sendable, Hashable {
        case number(Int)
        case text(String)
        case bytes(Data)
        case pair(String, String)
    }

    public let identifier: UInt8
    public let value: Value

    /// As in the specification, such as `Session Expiry Interval`.
    public var name: String { Self.forms[identifier]?.name ?? "\(identifier)" }

    fileprivate enum Form { case byte, two, four, variable, text, bytes, pair }

    fileprivate static let forms: [UInt8: (name: String, form: Form)] = [
        0x01: ("Payload Format Indicator", .byte), 0x02: ("Message Expiry Interval", .four),
        0x03: ("Content Type", .text), 0x08: ("Response Topic", .text), 0x09: ("Correlation Data", .bytes),
        0x0B: ("Subscription Identifier", .variable), 0x11: ("Session Expiry Interval", .four),
        0x12: ("Assigned Client Identifier", .text), 0x13: ("Server Keep Alive", .two),
        0x15: ("Authentication Method", .text), 0x16: ("Authentication Data", .bytes),
        0x17: ("Request Problem Information", .byte), 0x18: ("Will Delay Interval", .four),
        0x19: ("Request Response Information", .byte), 0x1A: ("Response Information", .text),
        0x1C: ("Server Reference", .text), 0x1F: ("Reason String", .text), 0x21: ("Receive Maximum", .two),
        0x22: ("Topic Alias Maximum", .two), 0x23: ("Topic Alias", .two), 0x24: ("Maximum QoS", .byte),
        0x25: ("Retain Available", .byte), 0x26: ("User Property", .pair), 0x27: ("Maximum Packet Size", .four),
        0x28: ("Wildcard Subscription Available", .byte), 0x29: ("Subscription Identifier Available", .byte),
        0x2A: ("Shared Subscription Available", .byte),
    ]
}

extension ByteReader {
    fileprivate mutating func readMQTTBytes() throws -> Data { Data(try readBytes(Int(try readUInt16()))) }

    fileprivate mutating func readMQTTText() throws -> String { String(decoding: try readMQTTBytes(), as: UTF8.self) }

    private mutating func readMQTTNumber() throws -> Int {
        var value = 0
        for shift in stride(from: 0, to: 28, by: 7) {
            let byte = try readUInt8()
            value |= Int(byte & 0x7F) << shift
            if byte < 0x80 { return value }
        }
        throw DecodingError.malformed("MQTT: a number with 5 bytes")
    }

    /// The properties at this place. There are none before MQTT 5.
    fileprivate mutating func readMQTTProperties(_ version: UInt8) throws -> [MQTTProperty] {
        guard version >= 5 else { return [] }
        var reader = ByteReader(try readBytes(try readMQTTNumber()))
        var result: [MQTTProperty] = []
        while !reader.isAtEnd {
            let identifier = try reader.readUInt8()
            let value: MQTTProperty.Value
            switch MQTTProperty.forms[identifier]?.form {
            case .byte: value = .number(Int(try reader.readUInt8()))
            case .two: value = .number(Int(try reader.readUInt16()))
            case .four: value = .number(Int(try reader.readUInt32()))
            case .variable: value = .number(try reader.readMQTTNumber())
            case .text: value = .text(try reader.readMQTTText())
            case .bytes: value = .bytes(try reader.readMQTTBytes())
            case .pair: value = .pair(try reader.readMQTTText(), try reader.readMQTTText())
            case nil: throw DecodingError.malformed("MQTT: unknown property \(identifier)")
            }
            result.append(MQTTProperty(identifier: identifier, value: value))
        }
        return result
    }
}
