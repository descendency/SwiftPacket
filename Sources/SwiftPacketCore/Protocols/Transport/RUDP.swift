import Foundation

// MARK: - RUDP (Reliable UDP)

/// A Reliable UDP (RUDP) header.
public struct RUDP: Layer {
    public static let layerType = LayerType.rudp

    public let syn: Bool
    public let ack: Bool
    public let eak: Bool
    public let rst: Bool
    public let nul: Bool
    public let chk: Bool
    public let tcs: Bool
    public let headerLength: Int
    public let sequenceNumber: UInt8
    public let ackNumber: UInt8
    public let checksum: UInt16
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        syn: Bool = false, ack: Bool = false, eak: Bool = false, rst: Bool = false,
        nul: Bool = false, chk: Bool = false, tcs: Bool = false,
        sequenceNumber: UInt8 = 0, ackNumber: UInt8 = 0, checksum: UInt16 = 0,
        payload: Data = Data()
    ) {
        self.syn = syn; self.ack = ack; self.eak = eak; self.rst = rst
        self.nul = nul; self.chk = chk; self.tcs = tcs
        self.headerLength = 6
        self.sequenceNumber = sequenceNumber
        self.ackNumber = ackNumber
        self.checksum = checksum
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        syn: Bool, ack: Bool, eak: Bool, rst: Bool, nul: Bool, chk: Bool, tcs: Bool,
        headerLength: Int, sequenceNumber: UInt8, ackNumber: UInt8, checksum: UInt16,
        payload: Data, header: Data
    ) {
        self.syn = syn; self.ack = ack; self.eak = eak; self.rst = rst
        self.nul = nul; self.chk = chk; self.tcs = tcs
        self.headerLength = headerLength
        self.sequenceNumber = sequenceNumber
        self.ackNumber = ackNumber
        self.checksum = checksum
        self.payload = payload
        self.header = header
    }
}

public struct RUDPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        let headerLength = Int(try reader.readUInt8())
        guard headerLength >= 6, headerLength <= data.count else {
            throw DecodingError.malformed("RUDP header length \(headerLength)")
        }
        let seq = try reader.readUInt8()
        let ackNum = try reader.readUInt8()
        let checksum = try reader.readUInt16()
        if headerLength > 6 { try reader.skip(headerLength - 6) }
        let payload = reader.readRemaining()

        let layer = RUDP(
            syn: (flags & 0x80) != 0, ack: (flags & 0x40) != 0, eak: (flags & 0x20) != 0,
            rst: (flags & 0x10) != 0, nul: (flags & 0x08) != 0, chk: (flags & 0x04) != 0,
            tcs: (flags & 0x02) != 0, headerLength: headerLength,
            sequenceNumber: seq, ackNumber: ackNum, checksum: checksum,
            payload: payload, header: data.prefix(headerLength))
        return DecodeResult(layer: layer, next: payload.isEmpty ? .done : .next(.payload, payload))
    }
}

// MARK: - Serialization

extension RUDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var flags: UInt8 = 0
        if syn { flags |= 0x80 }
        if ack { flags |= 0x40 }
        if eak { flags |= 0x20 }
        if rst { flags |= 0x10 }
        if nul { flags |= 0x08 }
        if chk { flags |= 0x04 }
        if tcs { flags |= 0x02 }
        // Header bytes past the fixed six have no fields; a decoded header
        // keeps them (and its declared length).
        let extra = self.header.count > 6 ? self.header.dropFirst(6) : Data()
        var writer = ByteWriter(capacity: 6 + extra.count)
        writer.writeUInt8(flags)
        writer.writeUInt8(UInt8(truncatingIfNeeded: 6 + extra.count))
        writer.writeUInt8(sequenceNumber)
        writer.writeUInt8(ackNumber)
        writer.writeUInt16(0)
        writer.writeBytes(extra)
        var out = writer.data
        let cksum: UInt16
        if options.computeChecksums {
            // CHK says whether the checksum covers the data too.
            cksum = chk ? internetChecksum(header: out, payload: buffer) : internetChecksum(out)
        } else {
            cksum = checksum
        }
        out[out.startIndex + 4] = UInt8(cksum >> 8)
        out[out.startIndex + 5] = UInt8(cksum & 0xFF)
        buffer.prepend(out)
    }
}
