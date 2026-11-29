import Foundation

/// An NTP packet header (RFC 5905), UDP port 123.
public struct NTP: Layer {
    public static let layerType = LayerType.ntp

    /// Leap indicator (0–3).
    public let leapIndicator: UInt8
    public let version: UInt8
    /// 3 = client, 4 = server, 5 = broadcast, …
    public let mode: UInt8
    public let stratum: UInt8
    /// log2 seconds.
    public let poll: Int8
    /// log2 seconds.
    public let precision: Int8
    public let rootDelay: UInt32
    public let rootDispersion: UInt32
    public let referenceID: UInt32
    /// NTP 64-bit timestamps (seconds since 1900 in the high 32 bits).
    public let referenceTimestamp: UInt64
    public let originTimestamp: UInt64
    public let receiveTimestamp: UInt64
    public let transmitTimestamp: UInt64

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public init(
        leapIndicator: UInt8 = 0,
        version: UInt8 = 4,
        mode: UInt8 = 3,
        stratum: UInt8 = 0,
        poll: Int8 = 0,
        precision: Int8 = 0,
        rootDelay: UInt32 = 0,
        rootDispersion: UInt32 = 0,
        referenceID: UInt32 = 0,
        referenceTimestamp: UInt64 = 0,
        originTimestamp: UInt64 = 0,
        receiveTimestamp: UInt64 = 0,
        transmitTimestamp: UInt64 = 0
    ) {
        self.leapIndicator = leapIndicator
        self.version = version
        self.mode = mode
        self.stratum = stratum
        self.poll = poll
        self.precision = precision
        self.rootDelay = rootDelay
        self.rootDispersion = rootDispersion
        self.referenceID = referenceID
        self.referenceTimestamp = referenceTimestamp
        self.originTimestamp = originTimestamp
        self.receiveTimestamp = receiveTimestamp
        self.transmitTimestamp = transmitTimestamp
        self.bytes = Data()
    }

    fileprivate init(
        leapIndicator: UInt8, version: UInt8, mode: UInt8, stratum: UInt8, poll: Int8,
        precision: Int8, rootDelay: UInt32, rootDispersion: UInt32, referenceID: UInt32,
        referenceTimestamp: UInt64, originTimestamp: UInt64, receiveTimestamp: UInt64,
        transmitTimestamp: UInt64, bytes: Data
    ) {
        self.leapIndicator = leapIndicator
        self.version = version
        self.mode = mode
        self.stratum = stratum
        self.poll = poll
        self.precision = precision
        self.rootDelay = rootDelay
        self.rootDispersion = rootDispersion
        self.referenceID = referenceID
        self.referenceTimestamp = referenceTimestamp
        self.originTimestamp = originTimestamp
        self.receiveTimestamp = receiveTimestamp
        self.transmitTimestamp = transmitTimestamp
        self.bytes = bytes
    }

    public var modeName: String {
        switch mode {
        case 1: return "symmetric-active"
        case 2: return "symmetric-passive"
        case 3: return "client"
        case 4: return "server"
        case 5: return "broadcast"
        case 6: return "control"
        default: return "mode-\(mode)"
        }
    }

    /// Converts an NTP 64-bit timestamp to a `Date` (era 0).
    public static func date(fromTimestamp timestamp: UInt64) -> Date? {
        guard timestamp != 0 else { return nil }
        let seconds = Double(timestamp >> 32)
        let fraction = Double(timestamp & 0xFFFF_FFFF) / 4_294_967_296.0
        // NTP epoch (1900-01-01) is 2,208,988,800 s before the Unix epoch.
        return Date(timeIntervalSince1970: seconds + fraction - 2_208_988_800)
    }

    /// ``transmitTimestamp`` as a `Date`, when set.
    public var transmitDate: Date? { Self.date(fromTimestamp: transmitTimestamp) }
}

/// Decodes the fixed 48-byte NTP header.
public struct NTPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let first = try reader.readUInt8()
        let stratum = try reader.readUInt8()
        let poll = Int8(bitPattern: try reader.readUInt8())
        let precision = Int8(bitPattern: try reader.readUInt8())
        let rootDelay = try reader.readUInt32()
        let rootDispersion = try reader.readUInt32()
        let referenceID = try reader.readUInt32()
        let referenceTimestamp = try reader.readUInt64()
        let originTimestamp = try reader.readUInt64()
        let receiveTimestamp = try reader.readUInt64()
        let transmitTimestamp = try reader.readUInt64()

        let layer = NTP(
            leapIndicator: first >> 6,
            version: (first >> 3) & 0x07,
            mode: first & 0x07,
            stratum: stratum,
            poll: poll,
            precision: precision,
            rootDelay: rootDelay,
            rootDispersion: rootDispersion,
            referenceID: referenceID,
            referenceTimestamp: referenceTimestamp,
            originTimestamp: originTimestamp,
            receiveTimestamp: receiveTimestamp,
            transmitTimestamp: transmitTimestamp,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension NTP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 48)
        let first = ((leapIndicator & 0x03) << 6) | ((version & 0x07) << 3) | (mode & 0x07)
        writer.writeUInt8(first)
        writer.writeUInt8(stratum)
        writer.writeUInt8(UInt8(bitPattern: poll))
        writer.writeUInt8(UInt8(bitPattern: precision))
        writer.writeUInt32(rootDelay)
        writer.writeUInt32(rootDispersion)
        writer.writeUInt32(referenceID)
        writer.writeUInt64(referenceTimestamp)
        writer.writeUInt64(originTimestamp)
        writer.writeUInt64(receiveTimestamp)
        writer.writeUInt64(transmitTimestamp)
        buffer.prepend(writer.data)
    }
}
