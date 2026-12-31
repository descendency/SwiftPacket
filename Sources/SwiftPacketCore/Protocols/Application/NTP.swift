import Foundation

/// An NTP packet header (RFC 5905), UDP port 123.
///
/// Messages of mode 6 and 7 are not about time. Their content is in ``control``
/// or ``privateMessage``, and the leap indicator and all fields from
/// ``stratum`` to ``transmitTimestamp`` have no meaning.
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
    /// The content of a decoded control message (mode 6).
    public let control: Control?
    /// The content of a decoded private message (mode 7).
    public let privateMessage: Private?

    /// An NTP control message (RFC 9327 §2), as `ntpq` sends it.
    public struct Control: Sendable, Hashable {
        public let isResponse: Bool
        public let isError: Bool
        /// More fragments of the response follow.
        public let hasMore: Bool
        /// 1 = read status, 2 = read variables, …
        public let opcode: UInt8
        public let sequence: UInt16
        public let status: UInt16
        public let associationID: UInt16
        /// Where ``data`` belongs in the whole response.
        public let offset: UInt16
        /// The captured data, without padding and authenticator.
        public let data: Data
    }

    /// A private message of the reference implementation, as `ntpdc` sends it.
    public struct Private: Sendable, Hashable {
        public let isResponse: Bool
        /// More packets of the response follow.
        public let hasMore: Bool
        public let isAuthenticated: Bool
        public let sequence: UInt8
        public let implementation: UInt8
        /// 42 = list of recent clients (`monlist`), …
        public let requestCode: UInt8
        /// 0 = no error.
        public let errorCode: UInt8
        public let itemCount: UInt16
        public let itemSize: UInt16
        /// Everything after the eight bytes of the header.
        public let data: Data
    }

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
        self.control = nil
        self.privateMessage = nil
        self.bytes = Data()
    }

    fileprivate init(first: UInt8, control: Control? = nil, privateMessage: Private? = nil, bytes: Data) {
        self.init(
            first: first, stratum: 0, poll: 0, precision: 0, rootDelay: 0, rootDispersion: 0, referenceID: 0,
            referenceTimestamp: 0, originTimestamp: 0, receiveTimestamp: 0, transmitTimestamp: 0,
            control: control, privateMessage: privateMessage, bytes: bytes)
    }

    fileprivate init(
        first: UInt8, stratum: UInt8, poll: Int8, precision: Int8, rootDelay: UInt32, rootDispersion: UInt32,
        referenceID: UInt32, referenceTimestamp: UInt64, originTimestamp: UInt64, receiveTimestamp: UInt64,
        transmitTimestamp: UInt64, control: Control? = nil, privateMessage: Private? = nil, bytes: Data
    ) {
        self.leapIndicator = first >> 6
        self.version = (first >> 3) & 0x07
        self.mode = first & 0x07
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
        self.control = control
        self.privateMessage = privateMessage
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
        case 7: return "private"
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

/// Decodes the fixed 48-byte NTP header, or a control or private message.
public struct NTPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let first = try reader.readUInt8()
        switch first & 0x07 {
        case 6:
            return DecodeResult(
                layer: NTP(first: first, control: try Self.control(&reader), bytes: data), next: .done)
        case 7:
            return DecodeResult(
                layer: NTP(first: first, privateMessage: try Self.privateMessage(first, &reader), bytes: data),
                next: .done)
        default: break
        }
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
            first: first,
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

    private static func control(_ reader: inout ByteReader) throws -> NTP.Control {
        let flags = try reader.readUInt8()
        let sequence = try reader.readUInt16()
        let status = try reader.readUInt16()
        let associationID = try reader.readUInt16()
        let offset = try reader.readUInt16()
        let count = Int(try reader.readUInt16())
        return NTP.Control(
            isResponse: flags & 0x80 != 0, isError: flags & 0x40 != 0, hasMore: flags & 0x20 != 0,
            opcode: flags & 0x1F, sequence: sequence, status: status, associationID: associationID,
            offset: offset, data: Data(try reader.readBytes(min(count, reader.remaining))))
    }

    /// RFC 5905 reserves mode 7 for private use. This is the header of the
    /// reference implementation, from its `ntp_request.h`.
    private static func privateMessage(_ first: UInt8, _ reader: inout ByteReader) throws -> NTP.Private {
        let second = try reader.readUInt8()
        let implementation = try reader.readUInt8()
        let requestCode = try reader.readUInt8()
        let errorAndCount = try reader.readUInt16()
        let itemSize = try reader.readUInt16()
        return NTP.Private(
            isResponse: first & 0x80 != 0, hasMore: first & 0x40 != 0, isAuthenticated: second & 0x80 != 0,
            sequence: second & 0x7F, implementation: implementation, requestCode: requestCode,
            errorCode: UInt8(errorAndCount >> 12), itemCount: errorAndCount & 0x0FFF,
            itemSize: itemSize & 0x0FFF, data: Data(try reader.readBytes(reader.remaining)))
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
