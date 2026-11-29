import Foundation

// MARK: - CDP (Cisco Discovery Protocol)

/// One CDP TLV (type/length-prefixed value).
public struct CDPTLV: Sendable, Hashable {
    public let type: UInt16
    public let value: Data

    /// The value as UTF-8 text (device id, port id, version, platform, …).
    public var text: String { String(decoding: value, as: UTF8.self) }
}

/// A Cisco Discovery Protocol advertisement (carried in LLC/SNAP, OUI
/// `00:00:0c`, protocol `0x2000`).
public struct CDP: Layer {
    public static let layerType = LayerType.cdp

    public let version: UInt8
    /// Time-to-live in seconds.
    public let ttl: UInt8
    public let checksum: UInt16
    public let tlvs: [CDPTLV]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// The first TLV of the given type.
    public func tlv(_ type: UInt16) -> Data? { tlvs.first { $0.type == type }?.value }

    /// The advertised device identifier (TLV 1).
    public var deviceID: String? { tlv(1).map { String(decoding: $0, as: UTF8.self) } }
    /// The sending port identifier (TLV 3).
    public var portID: String? { tlv(3).map { String(decoding: $0, as: UTF8.self) } }
    /// The software version string (TLV 5).
    public var softwareVersion: String? { tlv(5).map { String(decoding: $0, as: UTF8.self) } }
    /// The platform string (TLV 6).
    public var platform: String? { tlv(6).map { String(decoding: $0, as: UTF8.self) } }
}

/// Decodes a CDP advertisement: a 4-byte header then type(2)/length(2) TLVs.
public struct CDPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt8()
        let ttl = try reader.readUInt8()
        let checksum = try reader.readUInt16()

        var tlvs: [CDPTLV] = []
        while reader.remaining >= 4 {
            guard let type = try? reader.readUInt16(), let length = try? reader.readUInt16(),
                length >= 4
            else { break }
            // The TLV length counts its own 4-byte header.
            guard let value = try? reader.readBytes(Int(length) - 4) else { break }
            tlvs.append(CDPTLV(type: type, value: value))
        }
        guard !tlvs.isEmpty else { throw DecodingError.malformed("CDP with no TLVs") }

        let layer = CDP(version: version, ttl: ttl, checksum: checksum, tlvs: tlvs, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension CDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
