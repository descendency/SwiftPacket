import Foundation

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

// MARK: - Serialization

extension ESP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt32(spi)
        writer.writeUInt32(sequenceNumber)
        if buffer.isEmpty && !encrypted.isEmpty {
            writer.writeBytes(encrypted)
        }
        buffer.prepend(writer.data)
    }
}
