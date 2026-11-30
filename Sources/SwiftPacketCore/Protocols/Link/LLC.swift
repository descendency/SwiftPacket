import Foundation

/// An IEEE 802.2 LLC header, with its SNAP extension when present.
public struct LLC: Layer {
    public static let layerType = LayerType.llc

    public let dsap: UInt8
    public let ssap: UInt8
    /// The control field: one byte for U-format frames (low two bits `11`),
    /// two bytes for I/S-format.
    public let control: UInt16
    /// The SNAP OUI, when DSAP/SSAP are `0xAA` (SNAP).
    public let oui: UInt32?
    /// The SNAP protocol id (an EtherType when ``oui`` is zero).
    public let snapType: EtherType?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        dsap: UInt8 = 0xAA, ssap: UInt8 = 0xAA, control: UInt16 = 0x03,
        oui: UInt32? = 0, snapType: EtherType? = nil, payload: Data = Data()
    ) {
        self.dsap = dsap
        self.ssap = ssap
        self.control = control
        self.oui = oui
        self.snapType = snapType
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        dsap: UInt8, ssap: UInt8, control: UInt16, oui: UInt32?, snapType: EtherType?,
        payload: Data, header: Data
    ) {
        self.dsap = dsap
        self.ssap = ssap
        self.control = control
        self.oui = oui
        self.snapType = snapType
        self.payload = payload
        self.header = header
    }
}

/// Decodes an 802.2 LLC header. STP BPDUs (DSAP `0x42`) chain to the ``STP``
/// decoder; SNAP frames with a zero OUI chain by their EtherType; everything
/// else is opaque payload.
public struct LLCDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let dsap = try reader.readUInt8()
        let ssap = try reader.readUInt8()
        let firstControl = try reader.readUInt8()

        // U-format frames (low two control bits set) have a 1-byte control
        // field; I/S-format have 2 bytes.
        var control = UInt16(firstControl)
        var headerLength = 3
        if firstControl & 0x03 != 0x03 {
            control = control << 8 | UInt16(try reader.readUInt8())
            headerLength = 4
        }

        var oui: UInt32?
        var snapType: EtherType?
        if dsap == 0xAA, ssap == 0xAA {
            oui = try reader.readUInt24()
            snapType = EtherType(rawValue: try reader.readUInt16())
            headerLength += 5
        }

        let payload = reader.readRemaining()
        let layer = LLC(
            dsap: dsap,
            ssap: ssap,
            control: control,
            oui: oui,
            snapType: snapType,
            payload: payload,
            header: data.prefix(headerLength)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        let next: LayerType
        if dsap == 0x42, ssap == 0x42 {
            next = .stp
        } else if oui == 0, let snapType {
            return DecodeResult(layer: layer, next: .etherType(snapType, payload))
        } else if oui == 0x00_000C, snapType?.rawValue == 0x2000 {
            next = .cdp  // Cisco SNAP OUI + CDP protocol id
        } else {
            next = .payload
        }
        return DecodeResult(layer: layer, next: .next(next, payload))
    }
}

// MARK: - Serialization

extension LLC: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(dsap)
        writer.writeUInt8(ssap)
        if (control & 0x03) == 0x03 && control <= 0xFF {
            writer.writeUInt8(UInt8(control))
        } else {
            writer.writeUInt16(control)
        }
        if dsap == 0xAA, ssap == 0xAA, let oui, let snapType {
            writer.writeUInt24(oui)
            writer.writeUInt16(snapType.rawValue)
        }
        buffer.prepend(writer.data)
    }
}
