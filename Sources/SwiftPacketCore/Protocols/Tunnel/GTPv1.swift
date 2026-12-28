import Foundation

// MARK: - GTPv1-U (3GPP TS 29.281, UDP 2152)

/// A GTPv1-U tunnel header (UDP port 2152), chaining G-PDU payloads (type 255)
/// directly to their inner IPv4 or IPv6 packet.
public struct GTPv1: Layer {
    public static let layerType = LayerType.gtpv1

    public let version: UInt8
    public let protocolType: Bool
    public let messageType: UInt8
    public let messageLength: UInt16
    /// Tunnel Endpoint Identifier.
    public let teid: UInt32
    public let sequenceNumber: UInt16?
    public let npduNumber: UInt8?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// Creates a GTPv1-U header for serialization or testing.
    public init(
        version: UInt8 = 1,
        protocolType: Bool = true,
        messageType: UInt8 = 0xFF,
        messageLength: UInt16 = 0,
        teid: UInt32,
        sequenceNumber: UInt16? = nil,
        npduNumber: UInt8? = nil,
        payload: Data = Data()
    ) {
        self.version = version
        self.protocolType = protocolType
        self.messageType = messageType
        self.messageLength = messageLength
        self.teid = teid
        self.sequenceNumber = sequenceNumber
        self.npduNumber = npduNumber
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, protocolType: Bool, messageType: UInt8, messageLength: UInt16,
        teid: UInt32, sequenceNumber: UInt16?, npduNumber: UInt8?, payload: Data, header: Data
    ) {
        self.version = version
        self.protocolType = protocolType
        self.messageType = messageType
        self.messageLength = messageLength
        self.teid = teid
        self.sequenceNumber = sequenceNumber
        self.npduNumber = npduNumber
        self.payload = payload
        self.header = header
    }
}

public struct GTPv1Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        let version = flags >> 5
        guard version == 1 else {
            throw DecodingError.invalidValue(field: "GTP version", value: UInt64(version))
        }
        let hasExt = (flags & 0x04) != 0
        let hasSeq = (flags & 0x02) != 0
        let hasNPDU = (flags & 0x01) != 0
        let messageType = try reader.readUInt8()
        let messageLength = try reader.readUInt16()
        let teid = try reader.readUInt32()

        var sequenceNumber: UInt16?
        var npduNumber: UInt8?
        if hasExt || hasSeq || hasNPDU {
            let seq = try reader.readUInt16()
            let npdu = try reader.readUInt8()
            var nextExt = try reader.readUInt8()
            if hasSeq { sequenceNumber = seq }
            if hasNPDU { npduNumber = npdu }
            var extCount = 0
            // The field is present, but means nothing, when only S or PN is set.
            while hasExt && nextExt != 0 && extCount < 16 {
                let extUnits = Int(try reader.readUInt8())
                guard extUnits > 0 else { break }
                try reader.skip(extUnits * 4 - 2)
                nextExt = try reader.readUInt8()
                extCount += 1
            }
        }

        let headerLen = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = GTPv1(
            version: version, protocolType: (flags & 0x10) != 0,
            messageType: messageType, messageLength: messageLength,
            teid: teid, sequenceNumber: sequenceNumber, npduNumber: npduNumber,
            payload: payload, header: data.prefix(headerLen))

        if payload.isEmpty { return DecodeResult(layer: layer, next: .done) }
        if messageType == 255 {  // G-PDU: inner IPv4 or IPv6 packet
            switch (payload.first ?? 0) >> 4 {
            case 4: return DecodeResult(layer: layer, next: .next(.ipv4, payload))
            case 6: return DecodeResult(layer: layer, next: .next(.ipv6, payload))
            default: break
            }
        }
        return DecodeResult(layer: layer, next: .next(.payload, payload))
    }
}

// MARK: - Serialization

extension GTPv1: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded header replays its bytes (extension headers included),
            // patching only the length when asked to fix lengths up.
            var out = Data(layerContents)
            if options.fixLengths, out.count >= 8 {
                let value = UInt16(truncatingIfNeeded: out.count - 8 + buffer.count)
                out[2] = UInt8(value >> 8)
                out[3] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        let hasSeq = sequenceNumber != nil
        let hasNPDU = npduNumber != nil
        let hasOpt = hasSeq || hasNPDU
        var flags: UInt8 = (version & 0x07) << 5
        if protocolType { flags |= 0x10 }
        if hasSeq { flags |= 0x02 }
        if hasNPDU { flags |= 0x01 }
        let msgLen = options.fixLengths ? (buffer.count + (hasOpt ? 4 : 0)) : Int(messageLength)
        var writer = ByteWriter(capacity: hasOpt ? 12 : 8)
        writer.writeUInt8(flags)
        writer.writeUInt8(messageType)
        writer.writeUInt16(UInt16(truncatingIfNeeded: msgLen))
        writer.writeUInt32(teid)
        if hasOpt {
            writer.writeUInt16(sequenceNumber ?? 0)
            writer.writeUInt8(npduNumber ?? 0)
            writer.writeUInt8(0)
        }
        buffer.prepend(writer.data)
    }
}
