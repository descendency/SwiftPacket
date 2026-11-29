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

// MARK: - IPsec

/// An IPsec ESP header (RFC 4303). Everything past SPI and sequence number is
/// encrypted, so this layer is terminal.
public struct ESP: Layer {
    public static let layerType = LayerType.esp

    /// The security parameters index identifying the SA.
    public let spi: UInt32
    public let sequenceNumber: UInt32
    /// The encrypted remainder (payload, padding, ICV).
    public let encrypted: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { encrypted }

    public init(spi: UInt32, sequenceNumber: UInt32, encrypted: Data = Data()) {
        self.spi = spi
        self.sequenceNumber = sequenceNumber
        self.encrypted = encrypted
        self.header = Data()
    }

    fileprivate init(spi: UInt32, sequenceNumber: UInt32, encrypted: Data, header: Data) {
        self.spi = spi
        self.sequenceNumber = sequenceNumber
        self.encrypted = encrypted
        self.header = header
    }
}

/// Decodes the 8-byte cleartext prefix of an ESP packet.
public struct ESPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let spi = try reader.readUInt32()
        let sequenceNumber = try reader.readUInt32()
        let encrypted = reader.readRemaining()

        let layer = ESP(
            spi: spi,
            sequenceNumber: sequenceNumber,
            encrypted: encrypted,
            header: data.prefix(8)
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

/// An IPsec Authentication Header (RFC 4302). Unlike ESP, AH does not encrypt,
/// so decoding continues into the protected payload.
public struct AH: Layer {
    public static let layerType = LayerType.ah

    /// The protocol of the protected payload.
    public let nextHeader: IPProtocol
    public let spi: UInt32
    public let sequenceNumber: UInt32
    /// The integrity check value.
    public let icv: Data
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        nextHeader: IPProtocol, spi: UInt32, sequenceNumber: UInt32,
        icv: Data = Data(repeating: 0, count: 12), payload: Data = Data()
    ) {
        self.nextHeader = nextHeader
        self.spi = spi
        self.sequenceNumber = sequenceNumber
        self.icv = icv
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        nextHeader: IPProtocol, spi: UInt32, sequenceNumber: UInt32,
        icv: Data, payload: Data, header: Data
    ) {
        self.nextHeader = nextHeader
        self.spi = spi
        self.sequenceNumber = sequenceNumber
        self.icv = icv
        self.payload = payload
        self.header = header
    }
}

/// Decodes an AH header and chains to the protected protocol.
public struct AHDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let nextHeader = IPProtocol(rawValue: try reader.readUInt8())
        // Payload length: AH length in 4-byte words, minus 2.
        let payloadLength = Int(try reader.readUInt8())
        try reader.skip(2)  // reserved
        let spi = try reader.readUInt32()
        let sequenceNumber = try reader.readUInt32()

        let headerLength = (payloadLength + 2) * 4
        let icvLength = headerLength - 12
        guard icvLength >= 0 else {
            throw DecodingError.malformed("AH header length underflow")
        }
        let icv = try reader.readBytes(icvLength)

        let payload = reader.readRemaining()
        let layer = AH(
            nextHeader: nextHeader,
            spi: spi,
            sequenceNumber: sequenceNumber,
            icv: icv,
            payload: payload,
            header: data.prefix(headerLength)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        return DecodeResult(layer: layer, next: .next(ipNextLayerType(for: nextHeader), payload))
    }
}

// MARK: - SCTP

/// Decoded SCTP DATA chunk body (chunk type 0, RFC 9260 §3.3.1).
public struct SCTPDataChunk: Sendable, Hashable {
    public let unordered: Bool
    public let beginFragment: Bool
    public let endFragment: Bool
    public let tsn: UInt32
    public let streamIdentifier: UInt16
    public let streamSequenceNumber: UInt16
    public let payloadProtocolID: UInt32
    public let userData: Data
}

/// Decoded SCTP INIT / INIT-ACK chunk body (chunk types 1/2, RFC 9260 §3.3.2).
public struct SCTPInitChunk: Sendable, Hashable {
    public let initiateTag: UInt32
    public let advertisedReceiverWindowCredit: UInt32
    public let outboundStreams: UInt16
    public let inboundStreams: UInt16
    public let initialTSN: UInt32
}

/// Decoded SCTP SACK chunk body (chunk type 3, RFC 9260 §3.3.4).
public struct SCTPSackChunk: Sendable, Hashable {
    public let cumulativeTSNAck: UInt32
    public let advertisedReceiverWindowCredit: UInt32
    public let gapAckBlocks: [(start: UInt16, end: UInt16)]
    public let duplicateTSNs: [UInt32]

    public static func == (lhs: SCTPSackChunk, rhs: SCTPSackChunk) -> Bool {
        lhs.cumulativeTSNAck == rhs.cumulativeTSNAck
            && lhs.advertisedReceiverWindowCredit == rhs.advertisedReceiverWindowCredit
            && lhs.gapAckBlocks.count == rhs.gapAckBlocks.count
            && zip(lhs.gapAckBlocks, rhs.gapAckBlocks).allSatisfy { $0.start == $1.start && $0.end == $1.end }
            && lhs.duplicateTSNs == rhs.duplicateTSNs
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(cumulativeTSNAck)
        hasher.combine(advertisedReceiverWindowCredit)
        for block in gapAckBlocks {
            hasher.combine(block.start)
            hasher.combine(block.end)
        }
        hasher.combine(duplicateTSNs)
    }
}

/// One SCTP chunk, with its raw value bytes and structured accessors for
/// DATA, INIT/INIT-ACK, and SACK chunks.
public struct SCTPChunk: Sendable, Hashable {
    /// 0 = DATA, 1 = INIT, 2 = INIT-ACK, 3 = SACK, 4 = HEARTBEAT, …
    public let type: UInt8
    public let flags: UInt8
    /// The declared chunk length (unpadded), including the 4-byte chunk header.
    public let length: Int
    /// The chunk value (contents after the 4-byte chunk header).
    public let value: Data

    public init(type: UInt8, flags: UInt8 = 0, value: Data = Data()) {
        self.type = type
        self.flags = flags
        self.length = 4 + value.count
        self.value = value
    }

    init(type: UInt8, flags: UInt8, length: Int, value: Data) {
        self.type = type
        self.flags = flags
        self.length = length
        self.value = value
    }

    /// Decoded DATA chunk, when `type == 0`.
    public var dataChunk: SCTPDataChunk? {
        guard type == 0 else { return nil }
        var r = ByteReader(value)
        guard let tsn = try? r.readUInt32(),
            let sid = try? r.readUInt16(),
            let ssn = try? r.readUInt16(),
            let ppid = try? r.readUInt32()
        else { return nil }
        return SCTPDataChunk(
            unordered: (flags & 0x04) != 0,
            beginFragment: (flags & 0x02) != 0,
            endFragment: (flags & 0x01) != 0,
            tsn: tsn, streamIdentifier: sid, streamSequenceNumber: ssn,
            payloadProtocolID: ppid, userData: Data(r.readRemaining()))
    }

    /// Decoded INIT / INIT-ACK chunk, when `type == 1` or `type == 2`.
    public var initChunk: SCTPInitChunk? {
        guard type == 1 || type == 2 else { return nil }
        var r = ByteReader(value)
        guard let tag = try? r.readUInt32(),
            let arwnd = try? r.readUInt32(),
            let outStreams = try? r.readUInt16(),
            let inStreams = try? r.readUInt16(),
            let tsn = try? r.readUInt32()
        else { return nil }
        return SCTPInitChunk(
            initiateTag: tag, advertisedReceiverWindowCredit: arwnd,
            outboundStreams: outStreams, inboundStreams: inStreams, initialTSN: tsn)
    }

    /// Decoded SACK chunk, when `type == 3`.
    public var sackChunk: SCTPSackChunk? {
        guard type == 3 else { return nil }
        var r = ByteReader(value)
        guard let cumTSN = try? r.readUInt32(),
            let arwnd = try? r.readUInt32(),
            let gapCount = try? r.readUInt16(),
            let dupCount = try? r.readUInt16()
        else { return nil }
        var gaps: [(start: UInt16, end: UInt16)] = []
        for _ in 0..<min(Int(gapCount), 1024) {
            guard let s = try? r.readUInt16(), let e = try? r.readUInt16() else { break }
            gaps.append((s, e))
        }
        var dups: [UInt32] = []
        for _ in 0..<min(Int(dupCount), 1024) {
            guard let d = try? r.readUInt32() else { break }
            dups.append(d)
        }
        return SCTPSackChunk(
            cumulativeTSNAck: cumTSN, advertisedReceiverWindowCredit: arwnd,
            gapAckBlocks: gaps, duplicateTSNs: dups)
    }

    public var typeName: String {
        switch type {
        case 0: return "DATA"
        case 1: return "INIT"
        case 2: return "INIT-ACK"
        case 3: return "SACK"
        case 4: return "HEARTBEAT"
        case 5: return "HEARTBEAT-ACK"
        case 6: return "ABORT"
        case 7: return "SHUTDOWN"
        case 8: return "SHUTDOWN-ACK"
        case 9: return "ERROR"
        case 10: return "COOKIE-ECHO"
        case 11: return "COOKIE-ACK"
        case 14: return "SHUTDOWN-COMPLETE"
        default: return "type-\(type)"
        }
    }
}

/// Computes the CRC-32C (Castagnoli, polynomial `0x82F63B78`) checksum used by SCTP (RFC 9260).
public func crc32c(_ data: Data) -> UInt32 {
    var crc: UInt32 = 0xFFFF_FFFF
    for byte in data {
        crc ^= UInt32(byte)
        for _ in 0..<8 {
            crc = (crc & 1) != 0 ? (crc >> 1) ^ 0x82F6_3B78 : (crc >> 1)
        }
    }
    return ~crc
}

/// An SCTP common header plus its chunk list (RFC 9260).
public struct SCTP: Layer {
    public static let layerType = LayerType.sctp

    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let verificationTag: UInt32
    public let checksum: UInt32
    public let chunks: [SCTPChunk]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// Verifies the SCTP CRC-32C checksum (RFC 9260 Appendix B: little-endian
    /// CRC-32C computed over the packet with bytes `8..<12` zeroed).
    public var isChecksumValid: Bool {
        guard bytes.count >= 12 else { return false }
        var copy = [UInt8](bytes)
        copy[8] = 0; copy[9] = 0; copy[10] = 0; copy[11] = 0
        let computed = crc32c(Data(copy))
        // SCTP stores CRC-32C in little-endian wire order (when read big-endian as `checksum`, swap).
        return computed == checksum.byteSwapped
    }

    public init(
        sourcePort: UInt16,
        destinationPort: UInt16,
        verificationTag: UInt32 = 0,
        checksum: UInt32 = 0,
        chunks: [SCTPChunk] = []
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.verificationTag = verificationTag
        self.checksum = checksum
        self.chunks = chunks
        self.bytes = Data()
    }

    fileprivate init(
        sourcePort: UInt16, destinationPort: UInt16, verificationTag: UInt32,
        checksum: UInt32, chunks: [SCTPChunk], bytes: Data
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.verificationTag = verificationTag
        self.checksum = checksum
        self.chunks = chunks
        self.bytes = bytes
    }
}

/// Decodes the SCTP common header and walks the chunk list. A truncated final
/// chunk is kept with the bytes that are present.
public struct SCTPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let sourcePort = try reader.readUInt16()
        let destinationPort = try reader.readUInt16()
        let verificationTag = try reader.readUInt32()
        let checksum = try reader.readUInt32()

        var chunks: [SCTPChunk] = []
        while reader.remaining >= 4 {
            let type = try reader.readUInt8()
            let flags = try reader.readUInt8()
            let length = Int(try reader.readUInt16())
            guard length >= 4 else {
                throw DecodingError.malformed("SCTP chunk length < 4")
            }
            let valueLength = min(length - 4, reader.remaining)
            let value = try reader.readBytes(valueLength)
            chunks.append(SCTPChunk(type: type, flags: flags, length: length, value: value))
            // Chunks are padded to 4-byte boundaries.
            let padding = (4 - length % 4) % 4
            try reader.skip(min(padding, reader.remaining))
        }

        let layer = SCTP(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            verificationTag: verificationTag,
            checksum: checksum,
            chunks: chunks,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - UDP-Lite

/// A UDP-Lite header (RFC 3828): UDP with a checksum-coverage field where
/// UDP's length field sits.
public struct UDPLite: Layer {
    public static let layerType = LayerType.udpLite

    public let sourcePort: UInt16
    public let destinationPort: UInt16
    /// How many leading bytes the checksum covers (0 = the whole datagram).
    public let checksumCoverage: Int
    public let checksum: UInt16
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        sourcePort: UInt16, destinationPort: UInt16,
        checksumCoverage: Int = 0, checksum: UInt16 = 0, payload: Data = Data()
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.checksumCoverage = checksumCoverage
        self.checksum = checksum
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        sourcePort: UInt16, destinationPort: UInt16,
        checksumCoverage: Int, checksum: UInt16, payload: Data, header: Data
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.checksumCoverage = checksumCoverage
        self.checksum = checksum
        self.payload = payload
        self.header = header
    }
}

/// Decodes the 8-byte UDP-Lite header.
public struct UDPLiteDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let sourcePort = try reader.readUInt16()
        let destinationPort = try reader.readUInt16()
        let checksumCoverage = Int(try reader.readUInt16())
        let checksum = try reader.readUInt16()

        let payload = reader.readRemaining()
        let layer = UDPLite(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            checksumCoverage: checksumCoverage,
            checksum: checksum,
            payload: payload,
            header: data.prefix(8)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.payload, payload))
    }
}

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
