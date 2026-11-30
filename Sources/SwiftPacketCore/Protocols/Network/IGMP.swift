import Foundation

// MARK: - IGMP

/// An IGMP message (RFC 2236 / RFC 3376). The v1/v2 fixed fields are decoded
/// for every message; v3 membership reports additionally expose their group
/// records.
public struct IGMP: Layer {
    public static let layerType = LayerType.igmp

    /// 0x11 query, 0x12 v1 report, 0x16 v2 report, 0x17 leave, 0x22 v3 report.
    public let type: UInt8
    /// Max response time in 1/10 s (v2 semantics; reserved in v1).
    public let maxResponseTime: UInt8
    public let checksum: UInt16
    /// The group address for v1/v2 messages (zero for general queries).
    public let groupAddress: IPv4Address?
    /// Group records of a v3 membership report: (recordType, multicast group).
    public let groupRecords: [IGMPGroupRecord]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public init(
        type: UInt8,
        maxResponseTime: UInt8 = 0,
        checksum: UInt16 = 0,
        groupAddress: IPv4Address? = nil,
        groupRecords: [IGMPGroupRecord] = []
    ) {
        self.type = type
        self.maxResponseTime = maxResponseTime
        self.checksum = checksum
        self.groupAddress = groupAddress
        self.groupRecords = groupRecords
        self.bytes = Data()
    }

    fileprivate init(
        type: UInt8, maxResponseTime: UInt8, checksum: UInt16,
        groupAddress: IPv4Address?, groupRecords: [IGMPGroupRecord], bytes: Data
    ) {
        self.type = type
        self.maxResponseTime = maxResponseTime
        self.checksum = checksum
        self.groupAddress = groupAddress
        self.groupRecords = groupRecords
        self.bytes = bytes
    }

    public var typeName: String {
        switch type {
        case 0x11: return "MembershipQuery"
        case 0x12: return "V1MembershipReport"
        case 0x16: return "V2MembershipReport"
        case 0x17: return "LeaveGroup"
        case 0x22: return "V3MembershipReport"
        default: return "type-\(type)"
        }
    }
}

/// One group record of an IGMPv3 membership report.
public struct IGMPGroupRecord: Sendable, Hashable {
    /// 1 = include, 2 = exclude, 3/4 = change-to, 5/6 = allow/block sources.
    public let recordType: UInt8
    public let multicastAddress: IPv4Address
    public let sourceAddresses: [IPv4Address]

    public init(recordType: UInt8, multicastAddress: IPv4Address, sourceAddresses: [IPv4Address] = []) {
        self.recordType = recordType
        self.multicastAddress = multicastAddress
        self.sourceAddresses = sourceAddresses
    }
}

/// Decodes IGMP v1/v2 messages and v3 membership reports.
public struct IGMPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let type = try reader.readUInt8()
        let maxResponseTime = try reader.readUInt8()
        let checksum = try reader.readUInt16()

        var groupAddress: IPv4Address?
        var groupRecords: [IGMPGroupRecord] = []

        if type == 0x22 {
            try reader.skip(2)  // reserved
            let recordCount = Int(try reader.readUInt16())
            for _ in 0..<recordCount {
                let recordType = try reader.readUInt8()
                let auxLength = Int(try reader.readUInt8())
                let sourceCount = Int(try reader.readUInt16())
                let multicast = try reader.readIPv4Address()
                var sources: [IPv4Address] = []
                for _ in 0..<sourceCount {
                    sources.append(try reader.readIPv4Address())
                }
                try reader.skip(auxLength * 4)
                groupRecords.append(
                    IGMPGroupRecord(
                        recordType: recordType,
                        multicastAddress: multicast,
                        sourceAddresses: sources
                    ))
            }
        } else {
            groupAddress = try reader.readIPv4Address()
        }

        let layer = IGMP(
            type: type,
            maxResponseTime: maxResponseTime,
            checksum: checksum,
            groupAddress: groupAddress,
            groupRecords: groupRecords,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension IGMP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded message replays its bytes (v3 query fields and auxiliary data included); with
            // checksums on, only the checksum is recomputed over them.
            var out = Data(layerContents)
            if options.computeChecksums, out.count >= 4 {
                out[2] = 0
                out[3] = 0
                let value = internetChecksum(out)
                out[2] = UInt8(value >> 8)
                out[3] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        var writer = ByteWriter(capacity: 16)
        writer.writeUInt8(type)
        writer.writeUInt8(maxResponseTime)
        writer.writeUInt16(0)  // checksum placeholder
        if type == 0x22 {
            writer.writeUInt16(0)  // reserved
            writer.writeUInt16(UInt16(truncatingIfNeeded: groupRecords.count))
            for rec in groupRecords {
                writer.writeUInt8(rec.recordType)
                writer.writeUInt8(0)  // aux data len
                writer.writeUInt16(UInt16(truncatingIfNeeded: rec.sourceAddresses.count))
                writer.writeUInt32(rec.multicastAddress.rawValue)
                for src in rec.sourceAddresses { writer.writeUInt32(src.rawValue) }
            }
        } else {
            writer.writeUInt32((groupAddress ?? .any).rawValue)
        }
        var out = writer.data
        let cksum = options.computeChecksums ? internetChecksum(out) : checksum
        out[out.startIndex + 2] = UInt8(cksum >> 8)
        out[out.startIndex + 3] = UInt8(cksum & 0xFF)
        buffer.prepend(out)
    }
}
