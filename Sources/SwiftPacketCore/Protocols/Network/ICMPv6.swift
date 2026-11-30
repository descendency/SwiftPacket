import Foundation

/// An ICMPv6 message header (RFC 4443).
public struct ICMPv6: Layer {
    public static let layerType = LayerType.icmpv6

    public let type: UInt8
    public let code: UInt8
    public let checksum: UInt16
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(4) }
    public var layerPayload: Data { payload }

    /// Creates an ICMPv6 header for packet crafting / serialization.
    public init(type: UInt8, code: UInt8 = 0, checksum: UInt16 = 0, payload: Data = Data()) {
        self.type = type
        self.code = code
        self.checksum = checksum
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(type: UInt8, code: UInt8, checksum: UInt16, payload: Data, decodedBytes: Data) {
        self.type = type
        self.code = code
        self.checksum = checksum
        self.payload = payload
        self.decodedBytes = decodedBytes
    }

    public var isEchoRequest: Bool { type == 128 }
    public var isEchoReply: Bool { type == 129 }

    /// Whether this is an error message that quotes the packet that caused it.
    /// In ICMPv6 the type space is split down the middle: types below 128 are
    /// errors, 128 and above are informational (RFC 4443 §2.1).
    public var isError: Bool { type < 128 }

    /// The echo identifier, for echo request/reply messages. Unlike ICMPv4,
    /// ICMPv6 carries it in the message body (the first four bytes of
    /// ``payload``), not the header.
    public var identifier: UInt16? {
        guard isEchoRequest || isEchoReply else { return nil }
        var reader = ByteReader(payload)
        return try? reader.readUInt16()
    }

    /// The echo sequence number, for echo request/reply messages.
    public var sequenceNumber: UInt16? {
        guard isEchoRequest || isEchoReply else { return nil }
        var reader = ByteReader(payload)
        guard (try? reader.skip(2)) != nil else { return nil }
        return try? reader.readUInt16()
    }

    /// The MTU reported by a "packet too big" (type 2) message.
    public var mtu: UInt32? {
        guard type == 2 else { return nil }
        var reader = ByteReader(payload)
        return try? reader.readUInt32()
    }

    /// A conventional name for the message type, e.g. `"EchoRequest"` or
    /// `"NeighborSolicitation"`; unrecognized types render as `"type-N"`.
    public var typeName: String { icmpv6TypeName(type) }

    // MARK: - Quoted packet

    /// The bytes of the original packet quoted by an error message. Error
    /// message bodies start with a four-byte type-specific field (unused
    /// bits, the MTU, or a pointer), followed by as much of the invoking
    /// packet as fit (RFC 4443).
    public var quotedData: Data? {
        guard isError, payload.count > 4 else { return nil }
        return payload.dropFirst(4)
    }

    /// Decodes the packet quoted by an error message. As with ICMPv4, quotes
    /// may be truncated; earlier layers survive a truncated tail.
    public func quotedPacket(using registry: DecoderRegistry) -> Packet? {
        guard let quoted = quotedData else { return nil }
        return Packet.decode(quoted, startingAt: .ipv6, using: registry)
    }

    /// The 5-tuple of the quoted packet, parsed leniently (see
    /// ``ICMPv4/quotedFlow``). Ports are read only when the quoted packet's
    /// next header is directly a port-bearing transport — a quote whose ports
    /// hide behind IPv6 extension headers yields `nil` ports.
    public var quotedFlow: ICMPv6QuotedFlow? {
        guard let quoted = quotedData else { return nil }
        return ICMPv6QuotedFlow(quoted)
    }
}

/// The 5-tuple of the original IPv6 packet quoted inside an ICMPv6 error
/// message. See ``ICMPv4QuotedFlow``.
public struct ICMPv6QuotedFlow: Sendable, Hashable {
    public let source: IPv6Address
    public let destination: IPv6Address
    public let proto: IPProtocol
    public let sourcePort: UInt16?
    public let destinationPort: UInt16?

    init?(_ quoted: Data) {
        var reader = ByteReader(quoted)
        guard
            let first = try? reader.peekUInt8(),
            first >> 4 == 6,
            (try? reader.skip(6)) != nil,
            let nextHeader = try? reader.readUInt8(),
            (try? reader.skip(1)) != nil,  // hop limit
            let source = try? reader.readIPv6Address(),
            let destination = try? reader.readIPv6Address()
        else { return nil }

        self.source = source
        self.destination = destination
        self.proto = IPProtocol(rawValue: nextHeader)

        var ports: (UInt16, UInt16)?
        if [.tcp, .udp, .sctp, .udpLite].contains(proto),
            let src = try? reader.readUInt16(),
            let dst = try? reader.readUInt16()
        {
            ports = (src, dst)
        }
        self.sourcePort = ports?.0
        self.destinationPort = ports?.1
    }
}

private func icmpv6TypeName(_ type: UInt8) -> String {
    switch type {
    case 1: return "DestinationUnreachable"
    case 2: return "PacketTooBig"
    case 3: return "TimeExceeded"
    case 4: return "ParameterProblem"
    case 128: return "EchoRequest"
    case 129: return "EchoReply"
    case 130: return "MulticastListenerQuery"
    case 131: return "MulticastListenerReport"
    case 132: return "MulticastListenerDone"
    case 133: return "RouterSolicitation"
    case 134: return "RouterAdvertisement"
    case 135: return "NeighborSolicitation"
    case 136: return "NeighborAdvertisement"
    case 137: return "Redirect"
    case 143: return "MulticastListenerReportV2"
    default: return "type-\(type)"
    }
}

/// Decodes the fixed 4-byte ICMPv6 header.
public struct ICMPv6Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try ICMPv6.decodeValue(data)
        return DecodeResult(layer: layer, next: next)
    }
}

extension ICMPv6 {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue(_ data: Data) throws -> (ICMPv6, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (ICMPv6, NextDecode) in
            let type = try reader.readUInt8()
            let code = try reader.readUInt8()
            let checksum = try reader.readUInt16()
            let payload = reader.readRemaining(of: data)

            let layer = ICMPv6(
                type: type,
                code: code,
                checksum: checksum,
                payload: payload,
                decodedBytes: data
            )
            return (layer, payload.isEmpty ? .done : .next(.payload, payload))
        }
    }
}

// MARK: - Serialization

extension ICMPv6: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 4)
        writer.writeUInt8(type)
        writer.writeUInt8(code)
        writer.writeUInt16(0)  // checksum placeholder
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            checksumValue = transportChecksum(
                pseudo: pseudo, protocolNumber: 58, transportLength: header.count + buffer.count,
                header: header, payload: buffer)
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 2] = UInt8(checksumValue >> 8)
        header[header.startIndex + 3] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}
