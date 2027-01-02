import Foundation

/// A packet that the Linux firewall logged to an `NFLOG` group, as in captures
/// with ``LinkType/nflog``: attributes, one of which is the packet itself.
public struct NFLog: Layer {
    public static let layerType = LayerType.nflog

    public struct Attribute: Sendable, Equatable {
        /// The number of `enum nfulnl_attr_type`, such as 10 for the prefix.
        public let type: UInt16
        public let value: Data
    }

    /// 2 for IPv4 and 10 for IPv6.
    public let addressFamily: UInt8
    public let version: UInt8
    /// The group that the firewall rule names.
    public let group: UInt16
    /// The attributes before the packet.
    public let attributes: [Attribute]
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// The text that the firewall rule adds, such as `"DROP "`.
    public var prefix: String? {
        attributes.first { $0.type == 10 }.map { String(decoding: $0.value.prefix { $0 != 0 }, as: UTF8.self) }
    }
    /// The number of the interface where the packet came in.
    public var inputInterface: UInt32? { number(4) }
    /// The number of the interface where the packet goes out.
    public var outputInterface: UInt32? { number(5) }

    private func number(_ type: UInt16) -> UInt32? {
        guard let value = attributes.first(where: { $0.type == type })?.value, value.count == 4 else { return nil }
        return value.reduce(0) { $0 << 8 | UInt32($1) }
    }
}

/// Decodes an NFLOG header. Lengths and types are in the byte order of the
/// computer that captured, which the packet does not say, so this tries little
/// endian first.
public struct NFLogDecoder: LayerDecoder {
    public init() {}

    private static let payloadType: UInt16 = 9

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let family = try reader.readUInt8()
        let version = try reader.readUInt8()
        let group = try reader.readUInt16()
        guard version == 0 else { throw DecodingError.malformed("NFLOG version \(version)") }
        guard let found = Self.attributes(data, bigEndian: false) ?? Self.attributes(data, bigEndian: true) else {
            throw DecodingError.malformed("NFLOG attributes")
        }
        let layer = NFLog(
            addressFamily: family, version: version, group: group, attributes: found.attributes,
            payload: found.payload, header: data.prefix(found.payload.startIndex - data.startIndex))
        if found.payload.isEmpty { return DecodeResult(layer: layer, next: .done) }
        let next: LayerType
        switch family {
        case 2: next = .ipv4
        case 10: next = .ipv6
        default: next = .payload
        }
        return DecodeResult(layer: layer, next: .next(next, found.payload))
    }

    /// The attributes up to the packet, and the packet. `nil` if the bytes make no sense.
    private static func attributes(
        _ data: Data, bigEndian: Bool
    ) -> (attributes: [NFLog.Attribute], payload: Data)? {
        var at = data.startIndex + 4
        var attributes: [NFLog.Attribute] = []
        func number(_ place: Int) -> Int {
            let (a, b) = (Int(data[place]), Int(data[place + 1]))
            return bigEndian ? a << 8 | b : b << 8 | a
        }
        while at + 4 <= data.endIndex {
            let length = number(at)
            // The two highest bits are flags of netlink.
            let type = UInt16(number(at + 2)) & 0x3FFF
            guard length >= 4 else { return nil }
            let end = at + length
            if type == payloadType {
                // The snapshot length can cut the packet.
                return (attributes, data[(at + 4)..<min(end, data.endIndex)])
            }
            guard end <= data.endIndex else { return nil }
            attributes.append(.init(type: type, value: data[(at + 4)..<end]))
            at += (length + 3) & ~3
        }
        // A rule can log without the packet.
        return at >= data.endIndex && !attributes.isEmpty ? (attributes, data[data.endIndex...]) : nil
    }
}

extension NFLog: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
