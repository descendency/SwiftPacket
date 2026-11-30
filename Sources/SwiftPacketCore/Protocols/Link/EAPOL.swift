import Foundation

/// An EAPOL (802.1X) packet header.
public struct EAPOL: Layer {
    public static let layerType = LayerType.eapol

    public let version: UInt8
    /// 0 = EAP-Packet, 1 = Start, 2 = Logoff, 3 = Key, 4 = Encapsulated-ASF-Alert.
    public let packetType: UInt8
    public let length: Int
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public var typeName: String {
        switch packetType {
        case 0: return "EAP-Packet"
        case 1: return "Start"
        case 2: return "Logoff"
        case 3: return "Key"
        case 4: return "Encapsulated-ASF-Alert"
        default: return "type-\(packetType)"
        }
    }
}

/// Decodes the 4-byte EAPOL header; the body (EAP or key descriptor) is
/// delivered as opaque payload.
public struct EAPOLDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt8()
        let packetType = try reader.readUInt8()
        let length = Int(try reader.readUInt16())
        let body = reader.readRemaining().prefix(length)

        let layer = EAPOL(
            version: version,
            packetType: packetType,
            length: length,
            payload: body,
            header: data.prefix(4)
        )
        // An EAP-Packet (type 0) carries an EAP message; other EAPOL types
        // (Start/Logoff/Key) carry opaque bodies.
        let next: LayerType = packetType == 0 ? .eap : .payload
        return DecodeResult(
            layer: layer, next: body.isEmpty ? .done : .next(next, body))
    }
}

// MARK: - Serialization

extension EAPOL: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded header replays its bytes (the header has no other fix-ups),
            // patching only the length when asked to fix lengths up.
            var out = Data(layerContents)
            if options.fixLengths, out.count >= 4 {
                let value = UInt16(truncatingIfNeeded: buffer.count)
                out[2] = UInt8(value >> 8)
                out[3] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        let bodyLen = options.fixLengths ? buffer.count : length
        var writer = ByteWriter(capacity: 4)
        writer.writeUInt8(version)
        writer.writeUInt8(packetType)
        writer.writeUInt16(UInt16(truncatingIfNeeded: bodyLen))
        buffer.prepend(writer.data)
    }
}
