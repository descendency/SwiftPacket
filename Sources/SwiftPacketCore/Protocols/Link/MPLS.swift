import Foundation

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

// MARK: - Serialization

extension MPLS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: labels.count * 4)
        for (idx, entry) in labels.enumerated() {
            // Bottom-of-stack is positional: set on the last entry only, so a
            // stack built with the initializer's default (`true`) on every
            // label still decodes as a stack.
            let bos = idx == labels.count - 1
            let word =
                ((entry.label & 0x000F_FFFF) << 12)
                | (UInt32(entry.trafficClass & 0x07) << 9)
                | (bos ? 0x0100 : 0)
                | UInt32(entry.ttl)
            writer.writeUInt32(word)
        }
        buffer.prepend(writer.data)
    }
}
