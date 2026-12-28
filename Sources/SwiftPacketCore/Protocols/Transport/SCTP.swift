import Foundation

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
        for _ in 0..<gapCount {
            guard let s = try? r.readUInt16(), let e = try? r.readUInt16() else { break }
            gaps.append((s, e))
        }
        var dups: [UInt32] = []
        for _ in 0..<dupCount {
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
    data.withUnsafeBytes { ~updateCRC32C(.max, with: $0) }
}

/// The CRC-32C of each byte value.
private let crc32cTable: [UInt32] = (0..<256).map { byte in
    var crc = UInt32(byte)
    for _ in 0..<8 {
        crc = (crc & 1) != 0 ? (crc >> 1) ^ 0x82F6_3B78 : crc >> 1
    }
    return crc
}

private func updateCRC32C(_ initial: UInt32, with bytes: UnsafeRawBufferPointer) -> UInt32 {
    crc32cTable.withUnsafeBufferPointer { table in
        var crc = initial
        for byte in bytes {
            crc = (crc >> 8) ^ table[Int(UInt8(truncatingIfNeeded: crc) ^ byte)]
        }
        return crc
    }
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
        let zeros: [UInt8] = [0, 0, 0, 0]
        let crc = bytes.withUnsafeBytes { raw in
            var crc = updateCRC32C(.max, with: UnsafeRawBufferPointer(rebasing: raw[..<8]))
            crc = zeros.withUnsafeBytes { updateCRC32C(crc, with: $0) }
            return updateCRC32C(crc, with: UnsafeRawBufferPointer(rebasing: raw[12...]))
        }
        // SCTP stores CRC-32C in little-endian wire order (when read big-endian as `checksum`, swap).
        return ~crc == checksum.byteSwapped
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

// MARK: - Serialization

extension SCTP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded packet replays its bytes; with checksums on, only
            // the CRC-32C is recomputed over them.
            var out = Data(layerContents)
            if options.computeChecksums, out.count >= 12 {
                for i in 8..<12 { out[i] = 0 }
                let crc = crc32c(out)
                // SCTP stores CRC-32C little-endian at bytes 8..<12.
                out[8] = UInt8(crc & 0xFF)
                out[9] = UInt8((crc >> 8) & 0xFF)
                out[10] = UInt8((crc >> 16) & 0xFF)
                out[11] = UInt8((crc >> 24) & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        var writer = ByteWriter(capacity: 32)
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt32(verificationTag)
        writer.writeUInt32(0)  // CRC-32C placeholder
        for chunk in chunks {
            let chunkLen = 4 + chunk.value.count
            writer.writeUInt8(chunk.type)
            writer.writeUInt8(chunk.flags)
            writer.writeUInt16(UInt16(truncatingIfNeeded: chunkLen))
            writer.writeBytes(chunk.value)
            let pad = (4 - chunkLen % 4) % 4
            if pad > 0 { writer.writeBytes(Data(repeating: 0, count: pad)) }
        }
        var out = writer.data
        let crc = options.computeChecksums ? crc32c(out) : checksum.byteSwapped
        // SCTP stores CRC-32C little-endian at bytes 8..<12.
        out[out.startIndex + 8] = UInt8(crc & 0xFF)
        out[out.startIndex + 9] = UInt8((crc >> 8) & 0xFF)
        out[out.startIndex + 10] = UInt8((crc >> 16) & 0xFF)
        out[out.startIndex + 11] = UInt8((crc >> 24) & 0xFF)
        buffer.prepend(out)
    }
}
