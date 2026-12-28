import Foundation

// MARK: - L2TPv2 (RFC 2661, UDP 1701)

/// An L2TPv2 header (RFC 2661, UDP port 1701). Data messages chain directly to ``PPP``.
public struct L2TP: Layer {
    public static let layerType = LayerType.l2tp

    /// `true` = control message, `false` = data message.
    public let isControl: Bool
    public let hasLength: Bool
    public let hasSequence: Bool
    public let hasOffset: Bool
    public let isPriority: Bool
    public let version: UInt8
    public let length: UInt16?
    public let tunnelID: UInt16
    public let sessionID: UInt16
    public let ns: UInt16?
    public let nr: UInt16?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        isControl: Bool = false,
        hasLength: Bool = false,
        hasSequence: Bool = false,
        hasOffset: Bool = false,
        isPriority: Bool = false,
        version: UInt8 = 2,
        length: UInt16? = nil,
        tunnelID: UInt16,
        sessionID: UInt16,
        ns: UInt16? = nil,
        nr: UInt16? = nil,
        payload: Data = Data()
    ) {
        self.isControl = isControl
        self.hasLength = hasLength || length != nil
        self.hasSequence = hasSequence || ns != nil || nr != nil
        self.hasOffset = hasOffset
        self.isPriority = isPriority
        self.version = version
        self.length = length
        self.tunnelID = tunnelID
        self.sessionID = sessionID
        self.ns = ns
        self.nr = nr
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        isControl: Bool, hasLength: Bool, hasSequence: Bool, hasOffset: Bool, isPriority: Bool,
        version: UInt8, length: UInt16?, tunnelID: UInt16, sessionID: UInt16,
        ns: UInt16?, nr: UInt16?, payload: Data, header: Data
    ) {
        self.isControl = isControl
        self.hasLength = hasLength
        self.hasSequence = hasSequence
        self.hasOffset = hasOffset
        self.isPriority = isPriority
        self.version = version
        self.length = length
        self.tunnelID = tunnelID
        self.sessionID = sessionID
        self.ns = ns
        self.nr = nr
        self.payload = payload
        self.header = header
    }
}

/// Decodes an L2TPv2 header and chains data messages to ``PPP``.
public struct L2TPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt16()
        let isControl = (flags & 0x8000) != 0
        let hasLength = (flags & 0x4000) != 0
        let hasSequence = (flags & 0x0800) != 0
        let hasOffset = (flags & 0x0200) != 0
        let isPriority = (flags & 0x0100) != 0
        let version = UInt8(flags & 0x000F)
        // L2TPv3 shares the port but has a different header.
        guard version == 2 else {
            throw DecodingError.invalidValue(field: "L2TP version", value: UInt64(version))
        }

        let length: UInt16? = hasLength ? try reader.readUInt16() : nil
        let tunnelID = try reader.readUInt16()
        let sessionID = try reader.readUInt16()
        let ns: UInt16? = hasSequence ? try reader.readUInt16() : nil
        let nr: UInt16? = hasSequence ? try reader.readUInt16() : nil
        if hasOffset {
            let offsetSize = Int(try reader.readUInt16())
            try reader.skip(offsetSize)
        }

        let headerLen = reader.bytesRead
        var payload = reader.readRemaining()
        if let length, Int(length) >= headerLen, Int(length) <= data.count {
            payload = data[(data.startIndex + headerLen)..<(data.startIndex + Int(length))]
        }

        let layer = L2TP(
            isControl: isControl, hasLength: hasLength, hasSequence: hasSequence,
            hasOffset: hasOffset, isPriority: isPriority, version: version,
            length: length, tunnelID: tunnelID, sessionID: sessionID,
            ns: ns, nr: nr, payload: payload, header: data.prefix(headerLen))

        if payload.isEmpty { return DecodeResult(layer: layer, next: .done) }
        return DecodeResult(layer: layer, next: .next(isControl ? .payload : .ppp, payload))
    }
}

// MARK: - Serialization

extension L2TP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded header replays its bytes (offset padding included),
            // patching only the length when asked to fix lengths up.
            var out = Data(layerContents)
            if options.fixLengths, hasLength, out.count >= 4 {
                let value = UInt16(truncatingIfNeeded: out.count + buffer.count)
                out[2] = UInt8(value >> 8)
                out[3] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        var flags: UInt16 = UInt16(version & 0x0F)
        if isControl { flags |= 0x8000 }
        if hasLength { flags |= 0x4000 }
        if hasSequence { flags |= 0x0800 }
        if hasOffset { flags |= 0x0200 }
        if isPriority { flags |= 0x0100 }
        let headerLen = 6 + (hasLength ? 2 : 0) + (hasSequence ? 4 : 0) + (hasOffset ? 2 : 0)
        let totalLen = options.fixLengths ? headerLen + buffer.count : Int(length ?? 0)

        var writer = ByteWriter(capacity: headerLen)
        writer.writeUInt16(flags)
        if hasLength { writer.writeUInt16(UInt16(truncatingIfNeeded: totalLen)) }
        writer.writeUInt16(tunnelID)
        writer.writeUInt16(sessionID)
        if hasSequence {
            writer.writeUInt16(ns ?? 0)
            writer.writeUInt16(nr ?? 0)
        }
        if hasOffset { writer.writeUInt16(0) }  // offset size: no padding
        buffer.prepend(writer.data)
    }
}
