import Foundation

/// A PPPoE header (RFC 2516). Session-stage packets chain to ``PPP``;
/// discovery-stage packets (PADI/PADO/…) carry opaque tag payloads.
public struct PPPoE: Layer {
    public static let layerType = LayerType.pppoe

    public let version: UInt8
    public let type: UInt8
    /// 0 for session data; PADI/PADO/PADR/PADS/PADT codes during discovery.
    public let code: UInt8
    public let sessionID: UInt16
    public let length: Int
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        version: UInt8 = 1, type: UInt8 = 1, code: UInt8 = 0,
        sessionID: UInt16, length: Int = 0, payload: Data = Data()
    ) {
        self.version = version
        self.type = type
        self.code = code
        self.sessionID = sessionID
        self.length = length
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, type: UInt8, code: UInt8, sessionID: UInt16,
        length: Int, payload: Data, header: Data
    ) {
        self.version = version
        self.type = type
        self.code = code
        self.sessionID = sessionID
        self.length = length
        self.payload = payload
        self.header = header
    }

    public var isSessionData: Bool { code == 0 }
}

/// Decodes the 6-byte PPPoE header.
public struct PPPoEDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let versionType = try reader.readUInt8()
        let code = try reader.readUInt8()
        let sessionID = try reader.readUInt16()
        let length = Int(try reader.readUInt16())

        let base = data.startIndex
        let end = min(base + 6 + length, data.endIndex)
        let payload = data[(base + 6)..<max(base + 6, end)]

        let layer = PPPoE(
            version: versionType >> 4,
            type: versionType & 0x0F,
            code: code,
            sessionID: sessionID,
            length: length,
            payload: payload,
            header: data.prefix(6)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        return DecodeResult(
            layer: layer, next: .next(layer.isSessionData ? .ppp : .payload, payload))
    }
}

// MARK: - Serialization

extension PPPoE: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let len = options.fixLengths ? buffer.count : length
        var writer = ByteWriter(capacity: 6)
        writer.writeUInt8(((version & 0x0F) << 4) | (type & 0x0F))
        writer.writeUInt8(code)
        writer.writeUInt16(sessionID)
        writer.writeUInt16(UInt16(truncatingIfNeeded: len))
        buffer.prepend(writer.data)
    }
}
