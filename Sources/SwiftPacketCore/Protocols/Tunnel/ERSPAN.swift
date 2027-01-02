import Foundation

/// An ERSPAN Type II (`0x88BE`, version 1) or Type III (`0x22EB`, version 2)
/// header — Cisco's remote SPAN mirroring encapsulation. Type I has no header, so its frame
/// follows ``GRE`` without this layer.
public struct ERSPAN: Layer {
    public static let layerType = LayerType.erspan

    /// 1 = Type II, 2 = Type III.
    public let version: UInt8
    /// The VLAN of the mirrored frame.
    public let vlan: UInt16
    /// Class of service.
    public let cos: UInt8
    /// The mirroring session id.
    public let sessionID: UInt16
    /// The port/index field (Type II) or platform subheader index (Type III).
    public let index: UInt32
    /// Type III 32-bit timestamp, when `version == 2`.
    public let timestamp: UInt32?
    /// Type III direction flag (0 = incoming, 1 = outgoing), when `version == 2`.
    public let direction: Bool?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        version: UInt8 = 1,
        vlan: UInt16 = 0,
        cos: UInt8 = 0,
        sessionID: UInt16 = 0,
        index: UInt32 = 0,
        timestamp: UInt32? = nil,
        direction: Bool? = nil,
        payload: Data = Data()
    ) {
        self.version = version
        self.vlan = vlan
        self.cos = cos
        self.sessionID = sessionID
        self.index = index
        self.timestamp = timestamp
        self.direction = direction
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, vlan: UInt16, cos: UInt8, sessionID: UInt16, index: UInt32,
        timestamp: UInt32?, direction: Bool?, payload: Data, header: Data
    ) {
        self.version = version
        self.vlan = vlan
        self.cos = cos
        self.sessionID = sessionID
        self.index = index
        self.timestamp = timestamp
        self.direction = direction
        self.payload = payload
        self.header = header
    }
}

/// Decodes ERSPAN Type II (8-byte) and Type III (12-byte + optional 8-byte
/// platform subheader) headers and chains to the mirrored Ethernet frame, or
/// to the bare IP packet that Type III can also carry.
public struct ERSPANDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let first = try reader.readUInt16()
        let version = UInt8(first >> 12)
        let vlan = first & 0x0FFF
        let second = try reader.readUInt16()
        let cos = UInt8(second >> 13)
        let sessionID = second & 0x03FF

        var index: UInt32 = 0
        var timestamp: UInt32?
        var direction: Bool?
        var next = LayerType.ethernet

        if version == 2 {
            // ERSPAN Type III: 12-byte base header (+ 8-byte optional subheader if O-bit set).
            timestamp = try reader.readUInt32()
            _ = try reader.readUInt16()  // SGT
            let flags = try reader.readUInt16()
            direction = (flags & 0x0008) != 0
            // Frame type: a mirrored packet can come without its link header.
            switch (flags >> 10) & 0x1F {
            case 0: next = .ethernet
            case 2: next = .rawIP
            default: next = .payload
            }
            let hasSubheader = (flags & 0x0001) != 0
            if hasSubheader {
                _ = try reader.readUInt32()  // platf_id + info1
                index = try reader.readUInt32()  // info2
            }
        } else {
            index = try reader.readUInt32() & 0x000F_FFFF
        }

        let headerLength = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = ERSPAN(
            version: version,
            vlan: vlan,
            cos: cos,
            sessionID: sessionID,
            index: index,
            timestamp: timestamp,
            direction: direction,
            payload: payload,
            header: data.prefix(headerLength)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(next, payload))
    }
}

// MARK: - Serialization

extension ERSPAN: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 12)
        writer.writeUInt16((UInt16(version & 0x0F) << 12) | (vlan & 0x0FFF))
        writer.writeUInt16((UInt16(cos & 0x07) << 13) | (sessionID & 0x03FF))
        if version == 2 {
            writer.writeUInt32(timestamp ?? 0)
            writer.writeUInt16(0)  // SGT
            // A non-zero index travels in the optional platform subheader
            // (O bit), which is where the decoder reads it from.
            var flags: UInt16 = (direction == true) ? 0x0008 : 0
            if index != 0 { flags |= 0x0001 }
            writer.writeUInt16(flags)
            if index != 0 {
                writer.writeUInt32(0)  // platform id + info1
                writer.writeUInt32(index)  // info2
            }
        } else {
            writer.writeUInt32(index & 0x000F_FFFF)
        }
        buffer.prepend(writer.data)
    }
}
