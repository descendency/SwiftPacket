import Foundation

// MARK: - RADIUS (RFC 2865, UDP 1812/1813, or 1645/1646 before)

public struct RADIUSAttribute: Sendable, Hashable {
    public let type: UInt8
    public let value: Data
    public var text: String { String(decoding: value, as: UTF8.self) }
}

public struct RADIUS: Layer {
    public static let layerType = LayerType.radius

    /// 1 Access-Request, 2 Access-Accept, 3 Access-Reject, 4 Accounting-Request,
    /// 5 Accounting-Response, 11 Access-Challenge.
    public let code: UInt8
    public let identifier: UInt8
    public let length: UInt16
    public let authenticator: Data
    public let attributes: [RADIUSAttribute]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public var codeName: String {
        switch code {
        case 1: return "Access-Request"
        case 2: return "Access-Accept"
        case 3: return "Access-Reject"
        case 4: return "Accounting-Request"
        case 5: return "Accounting-Response"
        case 11: return "Access-Challenge"
        case 12: return "Status-Server"
        case 40: return "Disconnect-Request"
        case 41: return "Disconnect-ACK"
        case 42: return "Disconnect-NAK"
        case 43: return "CoA-Request"
        case 44: return "CoA-ACK"
        case 45: return "CoA-NAK"
        default: return "code-\(code)"
        }
    }

    public var userName: String? { attributes.first { $0.type == 1 }?.text }
}

public struct RADIUSDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let code = try reader.readUInt8()
        let identifier = try reader.readUInt8()
        let length = try reader.readUInt16()
        guard length >= 20 else { throw DecodingError.malformed("RADIUS length < 20") }
        let authenticator = try reader.readBytes(16)

        let end = min(Int(length), data.count)
        var attrReader = ByteReader(data[(data.startIndex + 20)..<(data.startIndex + end)])
        var attributes: [RADIUSAttribute] = []
        while attrReader.remaining >= 2 {
            let type = try attrReader.readUInt8()
            let attrLen = Int(try attrReader.readUInt8())
            guard attrLen >= 2, attrLen - 2 <= attrReader.remaining else { break }
            let value = try attrReader.readBytes(attrLen - 2)
            attributes.append(RADIUSAttribute(type: type, value: Data(value)))
        }

        let layer = RADIUS(
            code: code, identifier: identifier, length: length,
            authenticator: Data(authenticator), attributes: attributes,
            bytes: data.prefix(end))
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension RADIUS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
