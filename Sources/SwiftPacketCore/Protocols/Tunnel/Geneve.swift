import Foundation

// MARK: - Geneve (RFC 8926, UDP 6081)

/// One Geneve TLV option (class, type, variable-length value in 4-byte multiples).
public struct GeneveOption: Sendable, Hashable {
    public let optionClass: UInt16
    public let type: UInt8
    public let value: Data

    public init(optionClass: UInt16, type: UInt8, value: Data) {
        self.optionClass = optionClass
        self.type = type
        self.value = value
    }

    /// Whether the critical bit (bit 7 of `type`) is set.
    public var isCritical: Bool { (type & 0x80) != 0 }
}

/// A Geneve tunnel header (RFC 8926, UDP port 6081) — the modern overlay
/// encapsulation used by OVN, Kubernetes, and cloud virtual networks.
public struct Geneve: Layer {
    public static let layerType = LayerType.geneve

    public let version: UInt8
    public let isOAM: Bool
    public let hasCriticalOption: Bool
    /// Encapsulated protocol EtherType (e.g. `0x6558` Transparent Ethernet Bridging).
    public let protocolType: EtherType
    /// 24-bit Virtual Network Identifier.
    public let vni: UInt32
    public let options: [GeneveOption]
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        version: UInt8 = 0,
        isOAM: Bool = false,
        hasCriticalOption: Bool = false,
        protocolType: EtherType = .transparentEthernetBridging,
        vni: UInt32,
        options: [GeneveOption] = [],
        payload: Data = Data()
    ) {
        self.version = version
        self.isOAM = isOAM
        self.hasCriticalOption = hasCriticalOption
        self.protocolType = protocolType
        self.vni = vni & 0x00FF_FFFF
        self.options = options
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, isOAM: Bool, hasCriticalOption: Bool, protocolType: EtherType,
        vni: UInt32, options: [GeneveOption], payload: Data, header: Data
    ) {
        self.version = version
        self.isOAM = isOAM
        self.hasCriticalOption = hasCriticalOption
        self.protocolType = protocolType
        self.vni = vni
        self.options = options
        self.payload = payload
        self.header = header
    }
}

/// Decodes a Geneve header (8-byte base + variable 4-byte-aligned options) and
/// chains by its EtherType.
public struct GeneveDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let verOptLen = try reader.readUInt8()
        let version = verOptLen >> 6
        let optLengthBytes = Int(verOptLen & 0x3F) * 4
        let flags = try reader.readUInt8()
        let protocolType = EtherType(rawValue: try reader.readUInt16())
        let vni = try reader.readUInt24()
        try reader.skip(1)  // reserved

        let optionsData = optLengthBytes > 0 ? try reader.readBytes(optLengthBytes) : Data()
        var options: [GeneveOption] = []
        var optReader = ByteReader(optionsData)
        while optReader.remaining >= 4 {
            let cls = try optReader.readUInt16()
            let type = try optReader.readUInt8()
            let lenField = Int(try optReader.readUInt8() & 0x1F) * 4
            guard lenField <= optReader.remaining else { break }
            let val = try optReader.readBytes(lenField)
            options.append(GeneveOption(optionClass: cls, type: type, value: Data(val)))
        }

        let headerLen = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = Geneve(
            version: version,
            isOAM: (flags & 0x80) != 0,
            hasCriticalOption: (flags & 0x40) != 0,
            protocolType: protocolType,
            vni: vni,
            options: options,
            payload: payload,
            header: data.prefix(headerLen))

        if payload.isEmpty { return DecodeResult(layer: layer, next: .done) }
        return DecodeResult(
            layer: layer, next: .etherType(protocolType, payload))
    }
}

// MARK: - Serialization

extension Geneve: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var optWriter = ByteWriter()
        for opt in self.options {
            var val = opt.value
            guard val.count <= 124 else {
                throw SerializationError.valueTooLarge(.geneve, field: "option length")
            }
            let pad = (4 - val.count % 4) % 4
            if pad > 0 { val.append(Data(repeating: 0, count: pad)) }
            optWriter.writeUInt16(opt.optionClass)
            optWriter.writeUInt8(opt.type)
            optWriter.writeUInt8(UInt8(val.count / 4))
            optWriter.writeBytes(val)
        }
        guard optWriter.data.count <= 252 else {
            throw SerializationError.valueTooLarge(.geneve, field: "options length")
        }
        let optWords = UInt8(optWriter.data.count / 4)
        var writer = ByteWriter(capacity: 8 + optWriter.data.count)
        writer.writeUInt8(((version & 0x03) << 6) | optWords)
        var flags: UInt8 = 0
        if isOAM { flags |= 0x80 }
        if hasCriticalOption { flags |= 0x40 }
        writer.writeUInt8(flags)
        writer.writeUInt16(protocolType.rawValue)
        writer.writeUInt24(vni)
        writer.writeUInt8(0)
        writer.writeBytes(optWriter.data)
        buffer.prepend(writer.data)
    }
}
