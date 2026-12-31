import Foundation

// MARK: - CoAP (RFC 7252, UDP 5683)

/// A Constrained Application Protocol message.
public struct CoAP: Layer {
    public static let layerType = LayerType.coap

    public enum MessageType: UInt8, Sendable, Hashable, CaseIterable {
        case confirmable = 0
        case nonConfirmable = 1
        case acknowledgement = 2
        case reset = 3
    }

    public let type: MessageType
    public let code: CoAPCode
    public let messageID: UInt16
    /// Up to 8 bytes, or more with the extended lengths of RFC 8974.
    public let token: Data
    /// The options in the order of the message, which is that of their numbers.
    public let options: [CoAPOption]
    /// The bytes after the payload marker.
    public let payload: Data

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// Whether this is only an acknowledgement, a reset or a ping (RFC 7252 §4.1).
    public var isEmpty: Bool { code == .empty }

    /// The values of every option with `number`.
    public func values(of number: CoAPOption.Number) -> [Data] {
        options.compactMap { $0.number == number ? $0.value : nil }
    }

    /// The first option with `number`.
    public func option(_ number: CoAPOption.Number) -> CoAPOption? {
        options.first { $0.number == number }
    }

    private func texts(_ number: CoAPOption.Number) -> [String] {
        options.compactMap { $0.number == number ? $0.stringValue : nil }
    }

    /// The requested path, such as `/sensors/temp`. `/` without a Uri-Path option.
    public var uriPath: String { "/" + texts(.uriPath).joined(separator: "/") }
    /// The query arguments, such as `["unit=c", "n=1"]`.
    public var uriQuery: [String] { texts(.uriQuery) }
    public var uriHost: String? { option(.uriHost)?.stringValue }
    public var uriPort: UInt16? { option(.uriPort)?.integerValue.flatMap { UInt16(exactly: $0) } }
    /// Where a request created a resource.
    public var locationPath: String? {
        let parts = texts(.locationPath)
        return parts.isEmpty ? nil : "/" + parts.joined(separator: "/")
    }
    public var locationQuery: [String] { texts(.locationQuery) }
    public var proxyURI: String? { option(.proxyURI)?.stringValue }
    public var proxyScheme: String? { option(.proxyScheme)?.stringValue }

    public var contentFormat: CoAPContentFormat? { format(.contentFormat) }
    public var accept: CoAPContentFormat? { format(.accept) }
    private func format(_ number: CoAPOption.Number) -> CoAPContentFormat? {
        option(number)?.integerValue.flatMap { UInt16(exactly: $0) }.map(CoAPContentFormat.init(rawValue:))
    }

    /// Seconds that a response may be cached. `nil` without the option, which means 60.
    public var maxAge: UInt64? { option(.maxAge)?.integerValue }
    public var entityTags: [Data] { values(of: .eTag) }
    /// Zero registers and one cancels in a request. It orders notifications in a
    /// response (RFC 7641 §2).
    public var observe: UInt64? { option(.observe)?.integerValue }
    /// The part of the request body (RFC 7959).
    public var block1: CoAPBlock? { option(.block1)?.blockValue }
    /// The part of the response body (RFC 7959).
    public var block2: CoAPBlock? { option(.block2)?.blockValue }
    public var qBlock1: CoAPBlock? { option(.qBlock1)?.blockValue }
    public var qBlock2: CoAPBlock? { option(.qBlock2)?.blockValue }
    public var hopLimit: UInt64? { option(.hopLimit)?.integerValue }
    /// Whether object security (RFC 8613) protects the message.
    public var isOSCORE: Bool { option(.oscore) != nil }
}

/// A method or a response code, written `class.detail` such as `2.05`.
public struct CoAPCode: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public init(_ codeClass: UInt8, _ detail: UInt8) { rawValue = codeClass << 5 | detail & 0x1F }

    public var codeClass: UInt8 { rawValue >> 5 }
    public var detail: UInt8 { rawValue & 0x1F }

    public static let empty = CoAPCode(rawValue: 0)

    public var isRequest: Bool { codeClass == 0 && detail != 0 }
    public var isResponse: Bool { (2...5).contains(codeClass) }
    public var isError: Bool { codeClass == 4 || codeClass == 5 }

    /// The name of the method, for a known one.
    public var method: String? { isRequest ? Self.names[rawValue] : nil }
    /// The name of the method or response, for a known one.
    public var name: String? { Self.names[rawValue] }
    public var description: String { "\(codeClass).\(detail < 10 ? "0" : "")\(detail)" }

    private static let names: [UInt8: String] = [
        0x00: "Empty",
        0x01: "GET", 0x02: "POST", 0x03: "PUT", 0x04: "DELETE", 0x05: "FETCH", 0x06: "PATCH", 0x07: "iPATCH",
        0x41: "Created", 0x42: "Deleted", 0x43: "Valid", 0x44: "Changed", 0x45: "Content", 0x5F: "Continue",
        0x80: "Bad Request", 0x81: "Unauthorized", 0x82: "Bad Option", 0x83: "Forbidden", 0x84: "Not Found",
        0x85: "Method Not Allowed", 0x86: "Not Acceptable", 0x88: "Request Entity Incomplete", 0x89: "Conflict",
        0x8C: "Precondition Failed", 0x8D: "Request Entity Too Large", 0x8F: "Unsupported Content-Format",
        0x96: "Unprocessable Entity", 0x9D: "Too Many Requests",
        0xA0: "Internal Server Error", 0xA1: "Not Implemented", 0xA2: "Bad Gateway", 0xA3: "Service Unavailable",
        0xA4: "Gateway Timeout", 0xA5: "Proxying Not Supported", 0xA8: "Hop Limit Reached",
    ]
}

/// One option of a CoAP message.
public struct CoAPOption: Hashable, Sendable {
    public struct Number: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
        public let rawValue: UInt16
        public init(rawValue: UInt16) { self.rawValue = rawValue }

        public static let ifMatch = Number(rawValue: 1)
        public static let uriHost = Number(rawValue: 3)
        public static let eTag = Number(rawValue: 4)
        public static let ifNoneMatch = Number(rawValue: 5)
        public static let observe = Number(rawValue: 6)
        public static let uriPort = Number(rawValue: 7)
        public static let locationPath = Number(rawValue: 8)
        public static let oscore = Number(rawValue: 9)
        public static let uriPath = Number(rawValue: 11)
        public static let contentFormat = Number(rawValue: 12)
        public static let maxAge = Number(rawValue: 14)
        public static let uriQuery = Number(rawValue: 15)
        public static let hopLimit = Number(rawValue: 16)
        public static let accept = Number(rawValue: 17)
        public static let qBlock1 = Number(rawValue: 19)
        public static let locationQuery = Number(rawValue: 20)
        public static let block2 = Number(rawValue: 23)
        public static let block1 = Number(rawValue: 27)
        public static let size2 = Number(rawValue: 28)
        public static let qBlock2 = Number(rawValue: 31)
        public static let proxyURI = Number(rawValue: 35)
        public static let proxyScheme = Number(rawValue: 39)
        public static let size1 = Number(rawValue: 60)
        public static let echo = Number(rawValue: 252)
        public static let noResponse = Number(rawValue: 258)
        public static let requestTag = Number(rawValue: 292)

        fileprivate enum Format { case text, integer, opaque }

        private static let known: [UInt16: (name: String, format: Format)] = [
            1: ("If-Match", .opaque), 3: ("Uri-Host", .text), 4: ("ETag", .opaque), 5: ("If-None-Match", .opaque),
            6: ("Observe", .integer), 7: ("Uri-Port", .integer), 8: ("Location-Path", .text), 9: ("OSCORE", .opaque),
            11: ("Uri-Path", .text), 12: ("Content-Format", .integer), 14: ("Max-Age", .integer),
            15: ("Uri-Query", .text), 16: ("Hop-Limit", .integer), 17: ("Accept", .integer),
            19: ("Q-Block1", .integer), 20: ("Location-Query", .text), 23: ("Block2", .integer),
            27: ("Block1", .integer), 28: ("Size2", .integer), 31: ("Q-Block2", .integer), 35: ("Proxy-Uri", .text),
            39: ("Proxy-Scheme", .text), 60: ("Size1", .integer), 252: ("Echo", .opaque),
            258: ("No-Response", .integer), 292: ("Request-Tag", .opaque),
        ]
        /// The registered name, for a known option.
        public var name: String? { Self.known[rawValue]?.name }
        fileprivate var format: Format { Self.known[rawValue]?.format ?? .opaque }
        public var description: String { name ?? "Option-\(rawValue)" }

        /// Whether a receiver that does not know the option must reject the message.
        public var isCritical: Bool { rawValue & 1 != 0 }
        /// Whether a proxy that does not know the option must not forward it.
        public var isUnsafeToForward: Bool { rawValue & 2 != 0 }
    }

    public let number: Number
    public let value: Data

    public init(number: Number, value: Data) {
        self.number = number
        self.value = value
    }

    /// The value of an option that holds an integer of up to 8 bytes. No bytes mean zero.
    public var integerValue: UInt64? {
        guard number.format == .integer, value.count <= 8 else { return nil }
        return value.reduce(0) { $0 << 8 | UInt64($1) }
    }
    /// The value of an option that holds text.
    public var stringValue: String? {
        number.format == .text ? String(decoding: value, as: UTF8.self) : nil
    }
    /// The value of Block1, Block2, Q-Block1 or Q-Block2. `nil` for others, for more than
    /// three bytes, and for the reserved size.
    public var blockValue: CoAPBlock? {
        guard [.block1, .block2, .qBlock1, .qBlock2].contains(number), value.count <= 3,
            let raw = integerValue, raw & 7 != 7
        else { return nil }
        return CoAPBlock(number: Int(raw >> 4), more: raw & 8 != 0, size: 16 << Int(raw & 7))
    }
}

/// The part of a body that a message holds or asks for (RFC 7959 §2.2).
public struct CoAPBlock: Hashable, Sendable {
    /// The position, counted in blocks of `size` bytes.
    public let number: Int
    /// Whether more blocks follow.
    public let more: Bool
    /// 16 to 1024 bytes.
    public let size: Int

    public init(number: Int, more: Bool, size: Int) {
        self.number = number
        self.more = more
        self.size = size
    }
}

/// The media type of a CoAP payload, by its registered number.
public struct CoAPContentFormat: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    private static let names: [UInt16: String] = [
        0: "text/plain; charset=utf-8", 16: "application/cose; cose-type=\"cose-encrypt0\"",
        17: "application/cose; cose-type=\"cose-mac0\"", 18: "application/cose; cose-type=\"cose-sign1\"",
        40: "application/link-format", 41: "application/xml", 42: "application/octet-stream",
        47: "application/exi", 50: "application/json", 51: "application/json-patch+json",
        52: "application/merge-patch+json", 60: "application/cbor", 61: "application/cwt",
        62: "application/multipart-core", 63: "application/cbor-seq", 110: "application/senml+json",
        111: "application/sensml+json", 112: "application/senml+cbor", 113: "application/sensml+cbor",
        114: "application/senml-exi", 115: "application/sensml-exi",
    ]
    /// The media type, for a known number.
    public var name: String? { Self.names[rawValue] }
    public var description: String { name ?? "content-format-\(rawValue)" }
}

/// Decodes one CoAP datagram. A message that breaks the format of RFC 7252 §3 is an error.
public struct CoAPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let first = try reader.readUInt8()
        guard first >> 6 == 1 else {
            throw DecodingError.invalidValue(field: "CoAP version", value: UInt64(first >> 6))
        }
        guard let type = CoAP.MessageType(rawValue: first >> 4 & 3) else {
            throw DecodingError.malformed("invalid CoAP type")
        }
        let code = CoAPCode(rawValue: try reader.readUInt8())
        let messageID = try reader.readUInt16()
        let token = try reader.readBytes(try Self.length(first & 0x0F, &reader))

        var options: [CoAPOption] = []
        var payload = Data()
        var number = 0
        while !reader.isAtEnd {
            let head = try reader.readUInt8()
            if head == 0xFF {
                payload = reader.readRemaining()
                guard !payload.isEmpty else { throw DecodingError.malformed("CoAP payload marker without a payload") }
                break
            }
            number += try Self.length(head >> 4, &reader)
            let count = try Self.length(head & 0x0F, &reader)
            guard let known = UInt16(exactly: number) else {
                throw DecodingError.invalidValue(field: "CoAP option number", value: UInt64(number))
            }
            options.append(CoAPOption(number: .init(rawValue: known), value: try reader.readBytes(count)))
        }
        if code == .empty, data.count > 4 { throw DecodingError.malformed("CoAP empty message with content") }
        let layer = CoAP(
            type: type, code: code, messageID: messageID, token: token, options: options, payload: payload,
            bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }

    /// The length or difference that a half byte stands for, with its extra bytes.
    private static func length(_ short: UInt8, _ reader: inout ByteReader) throws -> Int {
        switch short {
        case 13: return Int(try reader.readUInt8()) + 13
        case 14: return Int(try reader.readUInt16()) + 269
        case 15: throw DecodingError.malformed("reserved CoAP length")
        default: return Int(short)
        }
    }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields.
extension CoAP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
