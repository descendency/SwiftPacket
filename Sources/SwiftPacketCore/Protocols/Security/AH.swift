import Foundation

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
        return DecodeResult(layer: layer, next: .ipProtocol(nextHeader, payload))
    }
}

// MARK: - Serialization

extension AH: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        // A decoded header replays its bytes, reserved bits included (they
        // have no fields), and has nothing to fix up.
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var paddedICV = icv
        let pad = (4 - paddedICV.count % 4) % 4
        if pad > 0 { paddedICV.append(Data(repeating: 0, count: pad)) }
        let payloadLenWords = try UInt8(
            fitting: (12 + paddedICV.count) / 4 - 2, field: "payload length", of: .ah)
        var writer = ByteWriter(capacity: 12 + paddedICV.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(payloadLenWords)
        writer.writeUInt16(0)
        writer.writeUInt32(spi)
        writer.writeUInt32(sequenceNumber)
        writer.writeBytes(paddedICV)
        buffer.prepend(writer.data)
    }
}
