import Foundation

// MARK: - EAP (Extensible Authentication Protocol)

/// An EAP message (RFC 3748), carried inside an EAPOL EAP-Packet.
public struct EAP: Layer {
    public static let layerType = LayerType.eap

    /// 1 request, 2 response, 3 success, 4 failure.
    public let code: UInt8
    public let identifier: UInt8
    public let length: UInt16
    /// The method type, for request/response messages (1 Identity, 4 MD5,
    /// 13 TLS, 25 PEAP, …); `nil` for success/failure.
    public let methodType: UInt8?
    public let typeData: Data

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public var codeName: String {
        switch code {
        case 1: return "Request"
        case 2: return "Response"
        case 3: return "Success"
        case 4: return "Failure"
        default: return "code-\(code)"
        }
    }

    /// The identity string, for an Identity request/response (method type 1).
    public var identity: String? {
        guard methodType == 1 else { return nil }
        return String(decoding: typeData, as: UTF8.self)
    }
}

/// Decodes an EAP message: code(1), id(1), length(2), and — for request and
/// response codes — a method type byte plus its data.
public struct EAPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let code = try reader.readUInt8()
        let identifier = try reader.readUInt8()
        let length = try reader.readUInt16()

        var methodType: UInt8?
        var typeData = Data()
        let declared = Int(length)
        let bodyEnd = (declared >= 4 && declared <= data.count) ? declared : data.count
        var bodyReader = ByteReader(data[(data.startIndex + 4)..<(data.startIndex + bodyEnd)])
        if code == 1 || code == 2 {  // request / response carry a method
            methodType = try? bodyReader.readUInt8()
            typeData = bodyReader.readRemaining()
        }
        let layer = EAP(
            code: code, identifier: identifier, length: length, methodType: methodType,
            typeData: typeData, bytes: data.prefix(bodyEnd))
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension EAP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
