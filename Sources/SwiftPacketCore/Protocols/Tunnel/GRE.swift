import Foundation

/// A GRE header (RFC 2784, with the RFC 2890 key/sequence extensions, legacy
/// RFC 1701 routing, and RFC 2637 version 1 / PPTP).
public struct GRE: Layer {
    public static let layerType = LayerType.gre

    public let checksumPresent: Bool
    public let keyPresent: Bool
    public let sequencePresent: Bool
    public let acknowledgmentPresent: Bool
    public let version: UInt8
    /// The EtherType of the encapsulated protocol.
    public let protocolType: EtherType
    public let checksum: UInt16?
    public let key: UInt32?
    public let sequenceNumber: UInt32?
    /// PPTP (GRE v1) acknowledgment number, when `acknowledgmentPresent` is set.
    public let acknowledgmentNumber: UInt32?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// Creates a GRE header for packet crafting / serialization.
    public init(
        checksumPresent: Bool = false,
        keyPresent: Bool = false,
        sequencePresent: Bool = false,
        acknowledgmentPresent: Bool = false,
        version: UInt8 = 0,
        protocolType: EtherType,
        checksum: UInt16? = nil,
        key: UInt32? = nil,
        sequenceNumber: UInt32? = nil,
        acknowledgmentNumber: UInt32? = nil,
        payload: Data = Data()
    ) {
        self.checksumPresent = checksumPresent || checksum != nil
        self.keyPresent = keyPresent || key != nil
        self.sequencePresent = sequencePresent || sequenceNumber != nil
        self.acknowledgmentPresent = acknowledgmentPresent || acknowledgmentNumber != nil
        self.version = version
        self.protocolType = protocolType
        self.checksum = checksum
        self.key = key
        self.sequenceNumber = sequenceNumber
        self.acknowledgmentNumber = acknowledgmentNumber
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        checksumPresent: Bool, keyPresent: Bool, sequencePresent: Bool,
        acknowledgmentPresent: Bool, version: UInt8, protocolType: EtherType,
        checksum: UInt16?, key: UInt32?, sequenceNumber: UInt32?,
        acknowledgmentNumber: UInt32?, payload: Data, header: Data
    ) {
        self.checksumPresent = checksumPresent
        self.keyPresent = keyPresent
        self.sequencePresent = sequencePresent
        self.acknowledgmentPresent = acknowledgmentPresent
        self.version = version
        self.protocolType = protocolType
        self.checksum = checksum
        self.key = key
        self.sequenceNumber = sequenceNumber
        self.acknowledgmentNumber = acknowledgmentNumber
        self.payload = payload
        self.header = header
    }
}

/// Decodes a GRE header and chains to the encapsulated protocol — IPv4/IPv6
/// tunnels, transparent Ethernet bridging, or ERSPAN. ERSPAN Type I has no
/// header of its own: the mirrored frame follows GRE directly, and the missing
/// sequence number tells it from Type II.
public struct GREDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt16()
        let protocolType = EtherType(rawValue: try reader.readUInt16())
        let version = UInt8(flags & 0x0007)

        let checksumPresent = flags & 0x8000 != 0
        let routingPresent = flags & 0x4000 != 0  // legacy RFC 1701
        let keyPresent = flags & 0x2000 != 0
        let sequencePresent = flags & 0x1000 != 0
        let acknowledgmentPresent = flags & 0x0080 != 0

        var checksum: UInt16?
        var key: UInt32?
        var sequenceNumber: UInt32?
        var acknowledgmentNumber: UInt32?

        if version == 1 {
            // RFC 2637 Enhanced GRE (PPTP): key (payload length + call ID) is always present.
            key = try reader.readUInt32()
            if sequencePresent { sequenceNumber = try reader.readUInt32() }
            if acknowledgmentPresent { acknowledgmentNumber = try reader.readUInt32() }
        } else {
            if checksumPresent || routingPresent {
                checksum = try reader.readUInt16()
                try reader.skip(2)  // reserved / offset field
            }
            if keyPresent { key = try reader.readUInt32() }
            if sequencePresent { sequenceNumber = try reader.readUInt32() }
            if routingPresent {
                // RFC 1701 §2.6: skip Source Route Entries until an entry with length 0.
                var entries = 0
                while entries < 64 {
                    _ = try reader.readUInt16()  // address family
                    _ = try reader.readUInt8()   // SRE offset
                    let sreLength = Int(try reader.readUInt8())
                    if sreLength == 0 { break }
                    try reader.skip(sreLength)
                    entries += 1
                }
            }
        }

        let headerLength = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = GRE(
            checksumPresent: checksumPresent,
            keyPresent: keyPresent || version == 1,
            sequencePresent: sequencePresent,
            acknowledgmentPresent: acknowledgmentPresent,
            version: version,
            protocolType: protocolType,
            checksum: checksum,
            key: key,
            sequenceNumber: sequenceNumber,
            acknowledgmentNumber: acknowledgmentNumber,
            payload: payload,
            header: data.prefix(headerLength)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        if protocolType == .erspan, version == 0, !sequencePresent {
            return DecodeResult(layer: layer, next: .next(.ethernet, payload))
        }
        return DecodeResult(
            layer: layer, next: .etherType(protocolType, payload))
    }
}

// MARK: - Serialization

extension GRE: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded header replays its bytes; with checksums on, only the
            // checksum is recomputed.
            var out = Data(layerContents)
            if version == 0, checksumPresent, options.computeChecksums {
                out[4] = 0
                out[5] = 0
                let value = internetChecksum(header: out, payload: buffer)
                out[4] = UInt8(value >> 8)
                out[5] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        var flags: UInt16 = UInt16(version & 0x07)
        if checksumPresent { flags |= 0x8000 }
        if keyPresent || version == 1 { flags |= 0x2000 }
        if sequencePresent { flags |= 0x1000 }
        if acknowledgmentPresent { flags |= 0x0080 }

        var writer = ByteWriter(capacity: 16)
        writer.writeUInt16(flags)
        writer.writeUInt16(protocolType.rawValue)
        if version == 1 {
            writer.writeUInt32(key ?? 0)
            if sequencePresent { writer.writeUInt32(sequenceNumber ?? 0) }
            if acknowledgmentPresent { writer.writeUInt32(acknowledgmentNumber ?? 0) }
        } else {
            if checksumPresent {
                writer.writeUInt16(checksum ?? 0)
                writer.writeUInt16(0)
            }
            if keyPresent { writer.writeUInt32(key ?? 0) }
            if sequencePresent { writer.writeUInt32(sequenceNumber ?? 0) }
        }
        var header = writer.data
        // RFC 2784: the checksum covers the GRE header and payload.
        if version == 0, checksumPresent, options.computeChecksums {
            let value = internetChecksum(header: header, payload: buffer)
            header[header.startIndex + 4] = UInt8(value >> 8)
            header[header.startIndex + 5] = UInt8(value & 0xFF)
        }
        buffer.prepend(header)
    }
}
