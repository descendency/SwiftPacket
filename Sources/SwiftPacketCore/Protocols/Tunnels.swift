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
/// tunnels, transparent Ethernet bridging, or ERSPAN.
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
        return DecodeResult(
            layer: layer, next: .next(etherNextLayerType(for: protocolType), payload))
    }
}

/// A VXLAN header (RFC 7348), carrying an inner Ethernet frame.
public struct VXLAN: Layer {
    public static let layerType = LayerType.vxlan

    /// Whether the VNI field is valid (the I flag).
    public let vniValid: Bool
    /// The 24-bit VXLAN network identifier.
    public let vni: UInt32
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// Creates a VXLAN header for packet crafting / serialization.
    public init(vni: UInt32, vniValid: Bool = true, payload: Data = Data()) {
        self.vniValid = vniValid
        self.vni = vni & 0x00FF_FFFF
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(vniValid: Bool, vni: UInt32, payload: Data, header: Data) {
        self.vniValid = vniValid
        self.vni = vni
        self.payload = payload
        self.header = header
    }
}

/// Decodes the 8-byte VXLAN header and chains to the inner Ethernet frame.
public struct VXLANDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        try reader.skip(3)  // reserved
        let vni = try reader.readUInt24()
        try reader.skip(1)  // reserved

        let payload = reader.readRemaining()
        let layer = VXLAN(
            vniValid: flags & 0x08 != 0,
            vni: vni,
            payload: payload,
            header: data.prefix(8)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.ethernet, payload))
    }
}

/// An EtherIP header (RFC 3378): Ethernet frames tunneled directly in IP
/// (protocol 97).
public struct EtherIP: Layer {
    public static let layerType = LayerType.etherIP

    public let version: UInt8
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(version: UInt8 = 3, payload: Data = Data()) {
        self.version = version
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(version: UInt8, payload: Data, header: Data) {
        self.version = version
        self.payload = payload
        self.header = header
    }
}

/// Decodes the 2-byte EtherIP header and chains to the inner Ethernet frame.
public struct EtherIPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let versionByte = try reader.readUInt8()
        try reader.skip(1)  // reserved

        let payload = reader.readRemaining()
        let layer = EtherIP(
            version: versionByte >> 4,
            payload: payload,
            header: data.prefix(2)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.ethernet, payload))
    }
}

/// An ERSPAN Type II (`0x88BE`, version 1) or Type III (`0x22EB`, version 2)
/// header — Cisco's remote SPAN mirroring encapsulation.
public struct ERSPAN: Layer {
    public static let layerType = LayerType.erspan

    /// 1 = Type II, 2 = Type III.
    public let version: UInt8
    /// The VLAN of the mirrored frame.
    public let vlan: UInt16
    /// Class of service.
    public let cos: UInt8
    /// The mirroring session id.
    public let sessionID: UInt16
    /// The port/index field (Type II) or platform subheader index (Type III).
    public let index: UInt32
    /// Type III 32-bit timestamp, when `version == 2`.
    public let timestamp: UInt32?
    /// Type III direction flag (0 = incoming, 1 = outgoing), when `version == 2`.
    public let direction: Bool?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        version: UInt8 = 1,
        vlan: UInt16 = 0,
        cos: UInt8 = 0,
        sessionID: UInt16 = 0,
        index: UInt32 = 0,
        timestamp: UInt32? = nil,
        direction: Bool? = nil,
        payload: Data = Data()
    ) {
        self.version = version
        self.vlan = vlan
        self.cos = cos
        self.sessionID = sessionID
        self.index = index
        self.timestamp = timestamp
        self.direction = direction
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, vlan: UInt16, cos: UInt8, sessionID: UInt16, index: UInt32,
        timestamp: UInt32?, direction: Bool?, payload: Data, header: Data
    ) {
        self.version = version
        self.vlan = vlan
        self.cos = cos
        self.sessionID = sessionID
        self.index = index
        self.timestamp = timestamp
        self.direction = direction
        self.payload = payload
        self.header = header
    }
}

/// Decodes ERSPAN Type II (8-byte) and Type III (12-byte + optional 8-byte
/// platform subheader) headers and chains to the mirrored Ethernet frame.
public struct ERSPANDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let first = try reader.readUInt16()
        let version = UInt8(first >> 12)
        let vlan = first & 0x0FFF
        let second = try reader.readUInt16()
        let cos = UInt8(second >> 13)
        let sessionID = second & 0x03FF

        var index: UInt32 = 0
        var timestamp: UInt32?
        var direction: Bool?

        if version == 2 {
            // ERSPAN Type III: 12-byte base header (+ 8-byte optional subheader if O-bit set).
            timestamp = try reader.readUInt32()
            _ = try reader.readUInt16()  // SGT
            let flags = try reader.readUInt16()
            direction = (flags & 0x0008) != 0
            let hasSubheader = (flags & 0x0001) != 0
            if hasSubheader {
                _ = try reader.readUInt32()  // platf_id + info1
                index = try reader.readUInt32()  // info2
            }
        } else {
            index = try reader.readUInt32() & 0x000F_FFFF
        }

        let headerLength = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = ERSPAN(
            version: version,
            vlan: vlan,
            cos: cos,
            sessionID: sessionID,
            index: index,
            timestamp: timestamp,
            direction: direction,
            payload: payload,
            header: data.prefix(headerLength)
        )
        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.ethernet, payload))
    }
}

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
            layer: layer, next: .next(etherNextLayerType(for: protocolType), payload))
    }
}

// MARK: - L2TPv2 (RFC 2661, UDP 1701)

/// An L2TPv2 header (RFC 2661, UDP port 1701). Data messages chain directly to ``PPP``.
public struct L2TP: Layer {
    public static let layerType = LayerType.l2tp

    /// `true` = control message, `false` = data message.
    public let isControl: Bool
    public let hasLength: Bool
    public let hasSequence: Bool
    public let hasOffset: Bool
    public let isPriority: Bool
    public let version: UInt8
    public let length: UInt16?
    public let tunnelID: UInt16
    public let sessionID: UInt16
    public let ns: UInt16?
    public let nr: UInt16?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        isControl: Bool = false,
        hasLength: Bool = false,
        hasSequence: Bool = false,
        hasOffset: Bool = false,
        isPriority: Bool = false,
        version: UInt8 = 2,
        length: UInt16? = nil,
        tunnelID: UInt16,
        sessionID: UInt16,
        ns: UInt16? = nil,
        nr: UInt16? = nil,
        payload: Data = Data()
    ) {
        self.isControl = isControl
        self.hasLength = hasLength || length != nil
        self.hasSequence = hasSequence || ns != nil || nr != nil
        self.hasOffset = hasOffset
        self.isPriority = isPriority
        self.version = version
        self.length = length
        self.tunnelID = tunnelID
        self.sessionID = sessionID
        self.ns = ns
        self.nr = nr
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        isControl: Bool, hasLength: Bool, hasSequence: Bool, hasOffset: Bool, isPriority: Bool,
        version: UInt8, length: UInt16?, tunnelID: UInt16, sessionID: UInt16,
        ns: UInt16?, nr: UInt16?, payload: Data, header: Data
    ) {
        self.isControl = isControl
        self.hasLength = hasLength
        self.hasSequence = hasSequence
        self.hasOffset = hasOffset
        self.isPriority = isPriority
        self.version = version
        self.length = length
        self.tunnelID = tunnelID
        self.sessionID = sessionID
        self.ns = ns
        self.nr = nr
        self.payload = payload
        self.header = header
    }
}

/// Decodes an L2TPv2 header and chains data messages to ``PPP``.
public struct L2TPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt16()
        let isControl = (flags & 0x8000) != 0
        let hasLength = (flags & 0x4000) != 0
        let hasSequence = (flags & 0x0800) != 0
        let hasOffset = (flags & 0x0200) != 0
        let isPriority = (flags & 0x0100) != 0
        let version = UInt8(flags & 0x000F)

        let length: UInt16? = hasLength ? try reader.readUInt16() : nil
        let tunnelID = try reader.readUInt16()
        let sessionID = try reader.readUInt16()
        let ns: UInt16? = hasSequence ? try reader.readUInt16() : nil
        let nr: UInt16? = hasSequence ? try reader.readUInt16() : nil
        if hasOffset {
            let offsetSize = Int(try reader.readUInt16())
            try reader.skip(offsetSize)
        }

        let headerLen = reader.bytesRead
        var payload = reader.readRemaining()
        if let length, Int(length) >= headerLen, Int(length) <= data.count {
            payload = data[(data.startIndex + headerLen)..<(data.startIndex + Int(length))]
        }

        let layer = L2TP(
            isControl: isControl, hasLength: hasLength, hasSequence: hasSequence,
            hasOffset: hasOffset, isPriority: isPriority, version: version,
            length: length, tunnelID: tunnelID, sessionID: sessionID,
            ns: ns, nr: nr, payload: payload, header: data.prefix(headerLen))

        if payload.isEmpty { return DecodeResult(layer: layer, next: .done) }
        return DecodeResult(layer: layer, next: .next(isControl ? .payload : .ppp, payload))
    }
}
