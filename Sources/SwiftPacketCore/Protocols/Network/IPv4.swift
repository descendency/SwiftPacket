import Foundation

/// An IPv4 packet header (RFC 791).
public struct IPv4: Layer {
    public static let layerType = LayerType.ipv4

    public let version: UInt8
    /// Header length in bytes (IHL × 4).
    public let headerLength: Int
    public let dscp: UInt8
    public let ecn: UInt8
    /// Total datagram length in bytes, from the header.
    public let totalLength: Int
    public let identification: UInt16
    public let dontFragment: Bool
    public let moreFragments: Bool
    /// Fragment offset in 8-byte units.
    public let fragmentOffset: UInt16
    public let ttl: UInt8
    public let proto: IPProtocol
    public let headerChecksum: UInt16
    public let sourceAddress: IPv4Address
    public let destinationAddress: IPv4Address
    public let options: Data
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(headerLength) }
    public var layerPayload: Data { payload }

    /// Creates an IPv4 header for packet crafting / serialization.
    public init(
        version: UInt8 = 4,
        headerLength: Int? = nil,
        dscp: UInt8 = 0,
        ecn: UInt8 = 0,
        totalLength: Int = 0,
        identification: UInt16 = 0,
        dontFragment: Bool = true,
        moreFragments: Bool = false,
        fragmentOffset: UInt16 = 0,
        ttl: UInt8 = 64,
        proto: IPProtocol,
        headerChecksum: UInt16 = 0,
        sourceAddress: IPv4Address,
        destinationAddress: IPv4Address,
        options: Data = Data(),
        payload: Data = Data()
    ) {
        self.version = version
        self.headerLength = headerLength ?? (20 + options.count)
        self.dscp = dscp
        self.ecn = ecn
        self.totalLength = totalLength
        self.identification = identification
        self.dontFragment = dontFragment
        self.moreFragments = moreFragments
        self.fragmentOffset = fragmentOffset
        self.ttl = ttl
        self.proto = proto
        self.headerChecksum = headerChecksum
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
        self.options = options
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(
        version: UInt8, headerLength: Int, dscp: UInt8, ecn: UInt8, totalLength: Int,
        identification: UInt16, dontFragment: Bool, moreFragments: Bool, fragmentOffset: UInt16,
        ttl: UInt8, proto: IPProtocol, headerChecksum: UInt16, sourceAddress: IPv4Address,
        destinationAddress: IPv4Address, options: Data, payload: Data, decodedBytes: Data
    ) {
        self.version = version
        self.headerLength = headerLength
        self.dscp = dscp
        self.ecn = ecn
        self.totalLength = totalLength
        self.identification = identification
        self.dontFragment = dontFragment
        self.moreFragments = moreFragments
        self.fragmentOffset = fragmentOffset
        self.ttl = ttl
        self.proto = proto
        self.headerChecksum = headerChecksum
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
        self.options = options
        self.payload = payload
        self.decodedBytes = decodedBytes
    }
}

/// Decodes an IPv4 header, validating version and IHL and clamping the payload
/// to the header's declared total length (so trailing link padding is not
/// mistaken for transport data).
public struct IPv4Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try IPv4.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

extension IPv4 {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (IPv4, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (IPv4, NextDecode) in

            let versionIHL = try reader.readUInt8()
            let version = versionIHL >> 4
            let ihl = Int(versionIHL & 0x0F)
            guard version == 4 else {
                throw DecodingError.invalidValue(field: "IP version", value: UInt64(version))
            }
            guard ihl >= 5 else {
                throw DecodingError.malformed("IPv4 IHL < 5")
            }
            let headerLength = ihl * 4

            let tos = try reader.readUInt8()
            let totalLength = Int(try reader.readUInt16())
            let identification = try reader.readUInt16()
            let flagsAndFragment = try reader.readUInt16()
            let ttl = try reader.readUInt8()
            let proto = IPProtocol(rawValue: try reader.readUInt8())
            let checksum = try reader.readUInt16()
            let source = try reader.readIPv4Address()
            let destination = try reader.readIPv4Address()

            let optionsLength = headerLength - 20
            guard optionsLength >= 0 else {
                throw DecodingError.malformed("IPv4 header length underflow")
            }
            let options = optionsLength > 0 ? try reader.readBytes(of: data, optionsLength) : Data()

            let base = data.startIndex
            let available = data.count
            let end = (totalLength >= headerLength && totalLength <= available) ? totalLength : available
            let payload = data[(base + headerLength)..<(base + end)]
            let fragmentOffset = flagsAndFragment & 0x1FFF

            let layer = IPv4(
                version: version,
                headerLength: headerLength,
                dscp: tos >> 2,
                ecn: tos & 0x03,
                totalLength: totalLength,
                identification: identification,
                dontFragment: (flagsAndFragment & 0x4000) != 0,
                moreFragments: (flagsAndFragment & 0x2000) != 0,
                fragmentOffset: fragmentOffset,
                ttl: ttl,
                proto: proto,
                headerChecksum: checksum,
                sourceAddress: source,
                destinationAddress: destination,
                options: options,
                payload: payload,
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            // Non-initial fragments carry no clean transport header.
            if fragmentOffset > 0 {
                return (layer, .next(.payload, payload))
            }
            return (layer, routing.ipProtocol(proto, payload))
        }
    }
}

func ipNextLayerType(for proto: IPProtocol) -> LayerType {
    switch proto {
    case .hopByHop: return .ipv6HopByHop
    case .icmp: return .icmpv4
    case .igmp: return .igmp
    case .ipv4: return .ipv4
    case .tcp: return .tcp
    case .udp: return .udp
    case .ipv6: return .ipv6
    case .routing: return .ipv6Routing
    case .fragment: return .ipv6Fragment
    case .gre: return .gre
    case .esp: return .esp
    case .ah: return .ah
    case .icmpv6: return .icmpv6
    case .destinationOptions: return .ipv6DestinationOptions
    case .etherIP: return .etherIP
    case .sctp: return .sctp
    case .udpLite: return .udpLite
    case .vrrp: return .vrrp
    case .ospf: return .ospf
    default: return .payload
    }
}

// MARK: - Serialization

extension IPv4: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let payloadLength = buffer.count
        var paddedOptions = self.options
        let padCount = (4 - paddedOptions.count % 4) % 4
        if padCount > 0 { paddedOptions.append(Data(repeating: 0, count: padCount)) }
        let actualHeaderLength = 20 + paddedOptions.count
        let ihl = (options.fixLengths ? actualHeaderLength : headerLength) / 4
        let total = options.fixLengths ? actualHeaderLength + payloadLength : totalLength

        var writer = ByteWriter(capacity: actualHeaderLength)
        writer.writeUInt8((version << 4) | UInt8(ihl & 0x0F))
        writer.writeUInt8((dscp << 2) | (ecn & 0x03))
        writer.writeUInt16(UInt16(total & 0xFFFF))
        writer.writeUInt16(identification)

        var flagsAndFragment = fragmentOffset & 0x1FFF
        if dontFragment { flagsAndFragment |= 0x4000 }
        if moreFragments { flagsAndFragment |= 0x2000 }
        // The reserved flag bit has no field; a decoded header keeps it.
        if decodedBytes.count >= 7 {
            flagsAndFragment |= UInt16(decodedBytes[decodedBytes.startIndex + 6] & 0x80) << 8
        }
        writer.writeUInt16(flagsAndFragment)

        writer.writeUInt8(ttl)
        writer.writeUInt8(proto.rawValue)
        writer.writeUInt16(0)  // checksum placeholder
        writer.writeUInt32(sourceAddress.rawValue)
        writer.writeUInt32(destinationAddress.rawValue)
        writer.writeBytes(paddedOptions)

        var header = writer.data
        let checksumValue = options.computeChecksums ? internetChecksum(header) : headerChecksum
        header[header.startIndex + 10] = UInt8(checksumValue >> 8)
        header[header.startIndex + 11] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}
