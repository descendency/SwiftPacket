import Foundation

/// One DHCPv6 option (a raw code/value pair; codes are 16-bit).
public struct DHCPv6Option: Sendable, Hashable {
    public let code: UInt16
    public let value: Data

    public init(code: UInt16, value: Data) {
        self.code = code
        self.value = value
    }
}

/// A DHCPv6 message (RFC 8415), UDP ports 546/547.
public struct DHCPv6: Layer {
    public static let layerType = LayerType.dhcpv6

    /// 1 SOLICIT, 2 ADVERTISE, 3 REQUEST, 5 RENEW, 7 REPLY, 12/13 relay …
    public let messageType: UInt8
    /// The 24-bit transaction id (zero for relay messages, which carry
    /// addresses instead).
    public let transactionID: UInt32
    public let options: [DHCPv6Option]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public init(messageType: UInt8, transactionID: UInt32, options: [DHCPv6Option] = []) {
        self.messageType = messageType
        self.transactionID = transactionID & 0x00FF_FFFF
        self.options = options
        self.bytes = Data()
    }

    fileprivate init(messageType: UInt8, transactionID: UInt32, options: [DHCPv6Option], bytes: Data) {
        self.messageType = messageType
        self.transactionID = transactionID
        self.options = options
        self.bytes = bytes
    }

    /// The first option with the given code.
    public func option(_ code: UInt16) -> Data? {
        options.first { $0.code == code }?.value
    }

    public var messageTypeName: String {
        switch messageType {
        case 1: return "SOLICIT"
        case 2: return "ADVERTISE"
        case 3: return "REQUEST"
        case 4: return "CONFIRM"
        case 5: return "RENEW"
        case 6: return "REBIND"
        case 7: return "REPLY"
        case 8: return "RELEASE"
        case 9: return "DECLINE"
        case 10: return "RECONFIGURE"
        case 11: return "INFORMATION-REQUEST"
        case 12: return "RELAY-FORW"
        case 13: return "RELAY-REPL"
        default: return "type-\(messageType)"
        }
    }

    /// Ordered DHCPv6 option codes present in this packet.
    public var optionSequence: [UInt16] {
        options.map(\.code)
    }

    /// Requested option codes from `OPTION_ORO` (option 6, RFC 8415 §21.7) in wire order.
    public var optionRequestList: [UInt16] {
        guard let raw = option(6), raw.count >= 2 else { return [] }
        var result: [UInt16] = []
        result.reserveCapacity(raw.count / 2)
        let base = raw.startIndex
        var offset = 0
        while offset + 2 <= raw.count {
            result.append(UInt16(raw[base + offset]) << 8 | UInt16(raw[base + offset + 1]))
            offset += 2
        }
        return result
    }

    /// The IANA Private Enterprise Number from `OPTION_VENDOR_CLASS` (option 16), if present.
    public var vendorClassEnterpriseNumber: UInt32? {
        guard let raw = option(16), raw.count >= 4 else { return nil }
        let base = raw.startIndex
        return UInt32(raw[base]) << 24 | UInt32(raw[base + 1]) << 16
            | UInt32(raw[base + 2]) << 8 | UInt32(raw[base + 3])
    }

    /// Compact DHCPv6 client fingerprint (`<msgType>:<optionSequence>:<oro>`)
    /// combining message type, ordered option codes, and option 6 ORO list.
    public var fingerprint: String {
        let optStr = optionSequence.map(String.init).joined(separator: ",")
        let oroStr = optionRequestList.map(String.init).joined(separator: ",")
        return "\(messageType):\(optStr):\(oroStr)"
    }
}

/// Decodes a DHCPv6 message (client/server form; relay messages decode their
/// type but no options).
public struct DHCPv6Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let messageType = try reader.readUInt8()
        var transactionID: UInt32 = 0
        var options: [DHCPv6Option] = []

        // Relay messages (12/13) have a different fixed header; leave their
        // nested payload undecoded.
        if messageType != 12, messageType != 13 {
            transactionID = try reader.readUInt24()
            while reader.remaining >= 4 {
                let code = try reader.readUInt16()
                let length = Int(try reader.readUInt16())
                guard let value = try? reader.readBytes(length) else { break }
                options.append(DHCPv6Option(code: code, value: value))
            }
        }

        let layer = DHCPv6(
            messageType: messageType,
            transactionID: transactionID,
            options: options,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension DHCPv6: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 32)
        writer.writeUInt8(messageType)
        writer.writeUInt24(transactionID)
        for opt in self.options {
            writer.writeUInt16(opt.code)
            writer.writeUInt16(UInt16(truncatingIfNeeded: opt.value.count))
            writer.writeBytes(opt.value)
        }
        buffer.prepend(writer.data)
    }
}
