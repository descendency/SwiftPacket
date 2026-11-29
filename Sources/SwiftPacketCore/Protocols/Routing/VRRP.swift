import Foundation

// MARK: - VRRP

/// A VRRPv2 advertisement (RFC 3768); v3 (RFC 5798) shares the layout with a
/// centiseconds interval and no authentication fields.
public struct VRRP: Layer {
    public static let layerType = LayerType.vrrp

    public let version: UInt8
    /// 1 = advertisement (the only defined type).
    public let type: UInt8
    /// Virtual router identifier.
    public let virtualRouterID: UInt8
    public let priority: UInt8
    /// The advertisement interval, in seconds (v2) or centiseconds (v3).
    public let advertisementInterval: UInt16
    public let checksum: UInt16
    /// The virtual router's IPv4 addresses.
    public let addresses: [IPv4Address]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public init(
        version: UInt8 = 2,
        type: UInt8 = 1,
        virtualRouterID: UInt8,
        priority: UInt8 = 100,
        advertisementInterval: UInt16 = 1,
        checksum: UInt16 = 0,
        addresses: [IPv4Address]
    ) {
        self.version = version
        self.type = type
        self.virtualRouterID = virtualRouterID
        self.priority = priority
        self.advertisementInterval = advertisementInterval
        self.checksum = checksum
        self.addresses = addresses
        self.bytes = Data()
    }

    fileprivate init(
        version: UInt8, type: UInt8, virtualRouterID: UInt8, priority: UInt8,
        advertisementInterval: UInt16, checksum: UInt16, addresses: [IPv4Address], bytes: Data
    ) {
        self.version = version
        self.type = type
        self.virtualRouterID = virtualRouterID
        self.priority = priority
        self.advertisementInterval = advertisementInterval
        self.checksum = checksum
        self.addresses = addresses
        self.bytes = bytes
    }
}

/// Decodes VRRP v2/v3 advertisements (over IPv4).
public struct VRRPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let versionType = try reader.readUInt8()
        let version = versionType >> 4
        let virtualRouterID = try reader.readUInt8()
        let priority = try reader.readUInt8()
        let addressCount = Int(try reader.readUInt8())

        let advertisementInterval: UInt16
        if version >= 3 {
            // v3: 4 bits reserved, 12 bits max-advertisement-interval.
            advertisementInterval = try reader.readUInt16() & 0x0FFF
        } else {
            // v2: auth type byte, then a 1-byte interval.
            try reader.skip(1)
            advertisementInterval = UInt16(try reader.readUInt8())
        }
        let checksum = try reader.readUInt16()

        var addresses: [IPv4Address] = []
        for _ in 0..<min(addressCount, 64) {
            addresses.append(try reader.readIPv4Address())
        }

        let layer = VRRP(
            version: version,
            type: versionType & 0x0F,
            virtualRouterID: virtualRouterID,
            priority: priority,
            advertisementInterval: advertisementInterval,
            checksum: checksum,
            addresses: addresses,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension VRRP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded message replays its bytes (v2 authentication included); with
            // checksums on, only the checksum is recomputed over them.
            var out = Data(layerContents)
            if options.computeChecksums, out.count >= 8 {
                out[6] = 0
                out[7] = 0
                let value = internetChecksum(out)
                out[6] = UInt8(value >> 8)
                out[7] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        var writer = ByteWriter(capacity: 16 + addresses.count * 4)
        writer.writeUInt8(((version & 0x0F) << 4) | (type & 0x0F))
        writer.writeUInt8(virtualRouterID)
        writer.writeUInt8(priority)
        writer.writeUInt8(UInt8(min(addresses.count, 255)))
        if version >= 3 {
            writer.writeUInt16(advertisementInterval & 0x0FFF)
        } else {
            writer.writeUInt8(0)  // auth type
            writer.writeUInt8(UInt8(truncatingIfNeeded: advertisementInterval))
        }
        writer.writeUInt16(0)  // checksum placeholder
        for addr in addresses { writer.writeUInt32(addr.rawValue) }
        if version < 3 { writer.writeUInt64(0) }  // v2 8-byte auth data
        var out = writer.data
        let cksum = options.computeChecksums ? internetChecksum(out) : checksum
        out[out.startIndex + 6] = UInt8(cksum >> 8)
        out[out.startIndex + 7] = UInt8(cksum & 0xFF)
        buffer.prepend(out)
    }
}
