import Foundation

/// An IEEE 802.1Q VLAN tag (or an 802.1ad service tag — Q-in-Q outer tags
/// simply chain to another ``Dot1Q`` layer).
public struct Dot1Q: Layer {
    public static let layerType = LayerType.vlan

    /// Priority code point (0–7).
    public let priority: UInt8
    /// Drop-eligible indicator.
    public let dropEligible: Bool
    /// VLAN identifier (0–4095).
    public let vlanID: UInt16
    /// The EtherType of the tagged payload.
    public let etherType: EtherType
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(4) }
    public var layerPayload: Data { payload }

    /// Creates an 802.1Q VLAN tag for packet crafting / serialization.
    public init(
        priority: UInt8 = 0,
        dropEligible: Bool = false,
        vlanID: UInt16,
        etherType: EtherType,
        payload: Data = Data()
    ) {
        self.priority = priority
        self.dropEligible = dropEligible
        self.vlanID = vlanID
        self.etherType = etherType
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(
        priority: UInt8, dropEligible: Bool, vlanID: UInt16,
        etherType: EtherType, payload: Data, decodedBytes: Data
    ) {
        self.priority = priority
        self.dropEligible = dropEligible
        self.vlanID = vlanID
        self.etherType = etherType
        self.payload = payload
        self.decodedBytes = decodedBytes
    }

    /// Concrete, non-boxing decode for ``StackDecoder``'s fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (Dot1Q, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (Dot1Q, NextDecode) in
            let tci = try reader.readUInt16()
            let etherType = EtherType(rawValue: try reader.readUInt16())
            let payload = reader.readRemaining(of: data)

            let layer = Dot1Q(
                priority: UInt8(tci >> 13),
                dropEligible: tci & 0x1000 != 0,
                vlanID: tci & 0x0FFF,
                etherType: etherType,
                payload: payload,
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            if etherType.rawValue < 1536 {
                return (layer, .next(.llc, payload))
            }
            return (layer, routing.etherType(etherType, payload))
        }
    }
}

/// Decodes a 4-byte 802.1Q tag and chains to the tagged payload's decoder.
public struct Dot1QDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try Dot1Q.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

/// One entry of an MPLS label stack.
public struct MPLSLabel: Sendable, Hashable {
    /// The 20-bit label value.
    public let label: UInt32
    /// Traffic class (the former EXP bits).
    public let trafficClass: UInt8
    /// Whether this is the bottom of the label stack.
    public let bottomOfStack: Bool
    public let ttl: UInt8

    public init(label: UInt32, trafficClass: UInt8 = 0, bottomOfStack: Bool = true, ttl: UInt8 = 64) {
        self.label = label & 0x000F_FFFF
        self.trafficClass = trafficClass & 0x07
        self.bottomOfStack = bottomOfStack
        self.ttl = ttl
    }
}

/// An MPLS label stack (RFC 3032).
public struct MPLS: Layer {
    public static let layerType = LayerType.mpls

    /// The label stack, outermost first. Always ends with the bottom-of-stack
    /// entry.
    public let labels: [MPLSLabel]
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(labels: [MPLSLabel], payload: Data = Data()) {
        self.labels = labels
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(labels: [MPLSLabel], payload: Data, header: Data) {
        self.labels = labels
        self.payload = payload
        self.header = header
    }
}

/// Decodes an MPLS label stack. MPLS carries no protocol field, so the payload
/// is identified by its leading version nibble (4 → IPv4, 6 → IPv6), the same
/// heuristic GoPacket and Wireshark use; anything else is an opaque payload
/// (e.g. an Ethernet pseudowire).
public struct MPLSDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        var labels: [MPLSLabel] = []
        while true {
            let entry = try reader.readUInt32()
            labels.append(
                MPLSLabel(
                    label: entry >> 12,
                    trafficClass: UInt8((entry >> 9) & 0x07),
                    bottomOfStack: entry & 0x100 != 0,
                    ttl: UInt8(entry & 0xFF)
                ))
            if entry & 0x100 != 0 { break }
            // A stack deeper than any sane network uses is malformed input.
            guard labels.count < 32 else {
                throw DecodingError.malformed("MPLS label stack too deep")
            }
        }
        let payload = reader.readRemaining()
        let layer = MPLS(
            labels: labels,
            payload: payload,
            header: data.prefix(labels.count * 4)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        let next: LayerType
        switch (payload.first ?? 0) >> 4 {
        case 4: next = .ipv4
        case 6: next = .ipv6
        default: next = .payload
        }
        return DecodeResult(layer: layer, next: .next(next, payload))
    }
}
