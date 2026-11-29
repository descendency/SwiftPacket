import Foundation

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

// MARK: - Serialization

extension UDPLite: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let coverage = checksumCoverage
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt16(UInt16(truncatingIfNeeded: coverage))
        writer.writeUInt16(0)
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            let total = header.count + buffer.count
            let coveredLen = (coverage == 0 || coverage >= total) ? total : max(8, coverage)
            let computed = transportChecksum(
                pseudo: pseudo, protocolNumber: 136, transportLength: total,
                header: header, payload: buffer, coveredLength: coveredLen)
            checksumValue = computed == 0 ? 0xFFFF : computed
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 6] = UInt8(checksumValue >> 8)
        header[header.startIndex + 7] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}
